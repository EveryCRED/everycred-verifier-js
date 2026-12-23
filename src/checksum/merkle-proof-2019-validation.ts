import { fetchExplorerTransaction, TransactionMissingError } from "../utils/explorer-lookup";
import { Buffer } from 'buffer';
import { isEmpty } from 'lodash';
import sha256 from 'sha256';
import nacl from 'tweetnacl';
import naclUtil from 'tweetnacl-util';
import Web3 from 'web3';
import {
  ALGORITHM_TYPES,
  BASE_API,
  BASE_NETWORK,
  BLOCKCHAIN_API_LIST,
  BUFFER_ENCODING_TYPE,
  CHECKSUM_MERKLEPROOF_CHECK_KEYS,
  CREDENTIALS_VALIDATORS_KEYS
} from '../constants/common';
import { Messages } from '../constants/messages';
import { Stages } from '../constants/stages';
import { CreateResponse, NetworkResponseStatus } from '../models/checksum.model';
import { ResponseMessage, VerificationConfig } from '../models/common.model';
import {
  deepCloneData,
  getDataFromKey,
  isKeyPresent,
  isObjectEmpty
} from '../utils/credential-util';
import { ed25519PublicKeyFromJwk, isDidDocumentProfile, resolveOfflinePublicKey, resolveVerificationMethod } from '../utils/did-key-resolver';
import { logger } from '../utils/logger';

export class MerkleProofValidator2019 {
  private credential: any;
  private decodedData: any;
  private normalizedDecodedData: any;
  private blockchainApiResponse: any;
  private isMerkleProofVerified: boolean = false;
  networkName: string = '';

  constructor(
    private progressCallback: (step: string, title: string, status: boolean, reason: string) => void,
    private readonly config: VerificationConfig = {},
    private readonly issuerProfileData: any = null
  ) { }

  /**
   * The function `validate` performs various checks on credential data and returns a response
   * indicating the status of the data integrity check.
   * @param {any} credentialData - The `credentialData` parameter is an object that contains the data
   * needed for the validation process. It is used as input for various validation checks and
   * verification steps within the `validate` function.
   * @param offChainVerification - When true, the blockchain anchor lookup is skipped. The local
   * Merkle checks are also skipped for Ed25519Signature2020 proofs, which do not depend on them.
   * @returns The function `validate` returns a promise that resolves to an object with the following
   * properties: `message` (string), `status` (boolean), and `networkName` (string).
   */
  async validate(credentialData: any, offChainVerification: boolean): Promise<NetworkResponseStatus> {
    await this.getData(credentialData);

    // fallback for optional blockchain verification (No blockchain data found)
    if (!Object.keys(this.credential?.proof?.merkleProof || {}).length) {
      return this.createResponse(Stages.dataIntegrityCheck, Messages.DATA_INTEGRITY_CHECK_SUCCESS, true, '');
    }

    if (isObjectEmpty(this.decodedData)) {
      return this.createResponse(Stages.dataIntegrityCheck, Messages.FETCHING_NORMALIZED_DECODED_DATA_ERROR, false, '');
    }

    const contextData: string[] = getDataFromKey(this.credential, CREDENTIALS_VALIDATORS_KEYS.context);
    const isV2Context = contextData.some(str => str.endsWith("v2"));
    const proofKey = isV2Context ? "cryptosuite" : "type";
    const isEd25519Proof = this.credential?.proof?.[proofKey] === ALGORITHM_TYPES.ED25519SIGNATURE2020;

    // The local Merkle checks need no network access. They always run on-chain, and
    // off-chain they run only for MerkleProof2019 credentials: verifyMerkleProof()
    // gates on the isMerkleProofVerified flag that verifyMerkleRootHash() sets, so
    // skipping them off-chain made those credentials fail unconditionally.
    // Ed25519Signature2020 credentials verify their signature directly and never read
    // that flag, so their off-chain behaviour is deliberately left unchanged.
    const checks: Promise<ResponseMessage>[] = [];

    if (!offChainVerification || !isEd25519Proof) {
      checks.push(
        this.checkDecodedAnchors(),
        this.checkDecodedPath(),
        this.checkDecodedMerkleRoot(),
        this.checkDecodedTargetHash(),
        this.verifyMerkleRootHash()
      );
    }

    // The blockchain anchor lookup is the only step needing an explorer/RPC call.
    if (!offChainVerification) {
      checks.push(this.fetchDataFromBlockchainAPI());
    } else {
      // fetchDataFromBlockchainAPI() is where networkName would normally be set, so
      // derive it here to keep reporting it when the lookup is skipped.
      this.networkName = this.resolveNetworkName();
    }

    const results = await Promise.all(checks);
    if (!results.every(check => check.status)) {
      return this.createResponse(Stages.dataIntegrityCheck, Messages.DATA_INTEGRITY_CHECK_FAILED, false, '');
    }

    const verificationStatus = isEd25519Proof
      ? (await this.verifyEd25519()).status
      : (await this.verifyMerkleProof()).status;

    if (verificationStatus) {
      return this.createResponse(Stages.dataIntegrityCheck, Messages.DATA_INTEGRITY_CHECK_SUCCESS, true, this.networkName);
    }

    return this.createResponse(Stages.dataIntegrityCheck, Messages.DATA_INTEGRITY_CHECK_FAILED, false, '');
  }

  /**
   * This function verifies the integrity of data using a Merkle proof.
   * @returns an object with the following properties:
   * - message: A string indicating the result of the data integrity check.
   * - status: A boolean indicating whether the data integrity check was successful or not.
   * - networkName: A string indicating the name of the network.
   */
  private async verifyMerkleProof(): Promise<NetworkResponseStatus> {
    const normalizedData = getDataFromKey(
      this.normalizedDecodedData,
      CHECKSUM_MERKLEPROOF_CHECK_KEYS.get_byte_array_to_issue
    );
    const encodedHash = await this.calculateHash(normalizedData);

    if (this.isMerkleProofVerified && encodedHash === this.decodedData.targetHash) {
      this.progressCallback(Stages.verifyTargetHash, Messages.VALIDATE_TARGET_HASH, true, Messages.CALCULATED_HASH_MATCHES_WITH_TARGETHASH);
      return { message: Messages.DATA_INTEGRITY_CHECK_SUCCESS, status: true, networkName: this.networkName };
    } else {
      this.progressCallback(Stages.verifyTargetHash, Messages.VALIDATE_TARGET_HASH, false, Messages.CALCULATED_HASH_DIFFER_FROM_TARGETHASH);
      return { message: Messages.DATA_INTEGRITY_CHECK_FAILED, status: false, networkName: this.networkName };
    }
  }

  /**
   * The `verifyEd25519` function verifies the Ed25519 signature of a credential by comparing it with the
   * calculated hash value.
   * @returns The function `verifyEd25519` returns a Promise that resolves to an object with the
   * following properties:
   */
  private async verifyEd25519(): Promise<NetworkResponseStatus> {
    try {
      const dataToVerify = { ...this.credential };
      delete dataToVerify.proof;

      // Convert data object to Uint8Array
      const dataString = JSON.stringify(dataToVerify);
      const messageUint8 = naclUtil.decodeUTF8(dataString);
      const signature = naclUtil.decodeBase64(this.credential?.proof?.proofValue);

      const verificationMethodRef = getDataFromKey(
        this.credential?.proof,
        CHECKSUM_MERKLEPROOF_CHECK_KEYS.verificationMethod
      );
      const pubKey = this.resolveEd25519PublicKey(verificationMethodRef);
      if (!pubKey) {
        this.progressCallback(Stages.verifyTargetHash, Messages.SIGNATURE_VERIFICATION, false, Messages.VERIFICATION_METHOD_NOT_FOUND);
        return { message: Messages.SIGNATURE_VERIFICATION, status: false, networkName: this.networkName };
      }

      // Verify the signature
      const isValid = nacl.sign.detached.verify(messageUint8, signature, pubKey);

      if (isValid) {
        this.progressCallback(Stages.verifyTargetHash, Messages.SIGNATURE_VERIFICATION, true, Messages.SIGNATURE_VERIFICATION_SUCCESS);
        return { message: Messages.SIGNATURE_VERIFICATION, status: true, networkName: this.networkName };
      } else {
        this.progressCallback(Stages.verifyTargetHash, Messages.SIGNATURE_VERIFICATION, false, Messages.SIGNATURE_VERIFICATION_FAILED);
        return { message: Messages.SIGNATURE_VERIFICATION, status: false, networkName: this.networkName };
      }
    } catch (error) {
      this.progressCallback(Stages.verifyTargetHash, Messages.SIGNATURE_VERIFICATION, false, Messages.SIGNATURE_VERIFICATION_FAILED);
      return { message: Messages.SIGNATURE_VERIFICATION, status: false, networkName: this.networkName };
    }
  }

  /**
   * Resolves the Ed25519 public key used to verify the credential signature.
   * Prefers a DID-document issuer profile: the credential's
   * `proof.verificationMethod` references a `verificationMethod` entry whose
   * `publicKeyJwk` carries the key. Falls back to the legacy behaviour where the
   * key is embedded after '#' in `proof.verificationMethod`.
   * @param verificationMethodRef - The credential proof's verificationMethod reference.
   * @returns The 32-byte public key, or null when it cannot be resolved.
   */
  private resolveEd25519PublicKey(verificationMethodRef: string): Uint8Array | null {
    // Caller-pinned key takes priority: it requires no network access at all,
    // so it works even when the issuer profile was never (and cannot be) fetched.
    const pinnedKey = resolveOfflinePublicKey(this.config?.offlinePublicKey, verificationMethodRef);
    if (pinnedKey) {
      logger('[EveryCred:key-resolution] Ed25519 path: using caller-supplied offlinePublicKey from config', 'log');
      return pinnedKey;
    }

    if (isDidDocumentProfile(this.issuerProfileData)) {
      logger('[EveryCred:key-resolution] Ed25519 path: resolving key from DID-document issuer profile', 'log');
      const vm = resolveVerificationMethod(this.issuerProfileData, verificationMethodRef);
      if (vm?.publicKeyJwk) {
        return ed25519PublicKeyFromJwk(vm.publicKeyJwk);
      }
      // DID-document profile present but no matching verificationMethod/publicKeyJwk.
      return null;
    }

    // Legacy: the base64 key is embedded after '#' in proof.verificationMethod.
    logger('[EveryCred:key-resolution] Ed25519 path: using legacy in-proof embedded key (no DID-document profile)', 'log');
    const legacyKey = verificationMethodRef?.split('#')[1];
    return legacyKey ? naclUtil.decodeBase64(legacyKey) : null;
  }

  /**
   * The `getData` function retrieves and processes data based on the provided credential data.
   * @param {any} credentialData - The `credentialData` parameter is an object that contains data
   * related to a credential. It may have the following properties:
   */
  private async getData(credentialData: any): Promise<void> {
    this.credential = deepCloneData(credentialData);
    const contextData: string[] = getDataFromKey(this.credential, CREDENTIALS_VALIDATORS_KEYS.context);

    const isV2Context = contextData.some(str => str.endsWith("v2"));
    const proofKey = isV2Context ? "cryptosuite" : "type";

    if (this.credential?.proof?.[proofKey] === ALGORITHM_TYPES.ED25519SIGNATURE2020 || Object.keys(this.credential?.proof?.merkleProof || {}).length) {
      this.normalizedDecodedData = await this.getNormalizedData();
      this.decodedData = getDataFromKey(
        this.normalizedDecodedData,
        CHECKSUM_MERKLEPROOF_CHECK_KEYS.decoded_proof_value
      );
    } else {
      this.decodedData = {};
    }
  }

  /**
   * The function `getNormalizedData` returns an object with a stringified version of `this.credential`
   * and the `merkleProof` value from `this.credential.proof`.
   * @returns an object with two properties: "get_byte_array_to_issue" and "decoded_proof_value". The
   * value of "get_byte_array_to_issue" is a stringified JSON representation of the "dataToNormalize"
   * object, with the "proof" property removed. The value of "decoded_proof_value" is the value of
   * "this.credential.proof.merkleProof".
   */
  private async getNormalizedData() {
    const dataToNormalize = { ...this.credential };
    delete dataToNormalize.proof;

    return { get_byte_array_to_issue: JSON.stringify(dataToNormalize), decoded_proof_value: this.credential?.proof?.merkleProof };
  }

  /**
   * The function checks if the decoded anchors data is present and returns a status and message
   * accordingly.
   * @returns an object with two properties: "message" and "status". The "message" property is a string
   * and the "status" property is a boolean.
   */
  private async checkDecodedAnchors(): Promise<ResponseMessage> {
    if (
      isKeyPresent(
        this.decodedData,
        CHECKSUM_MERKLEPROOF_CHECK_KEYS.anchors
      )
    ) {
      const anchorsData = getDataFromKey(
        this.decodedData,
        CHECKSUM_MERKLEPROOF_CHECK_KEYS.anchors
      );

      if (anchorsData?.length) {
        this.progressCallback(Stages.checkDecodedAnchors, Messages.ANCHOR_DECODED_DATA_KEY_VALIDATE, true, Messages.ANCHOR_DECODED_DATA_KEY_SUCCESS);
        return { message: Messages.ANCHOR_DECODED_DATA_KEY_SUCCESS, status: true };
      }
    }

    this.progressCallback(Stages.checkDecodedAnchors, Messages.ANCHOR_DECODED_DATA_KEY_VALIDATE, false, Messages.ANCHOR_DECODED_DATA_KEY_ERROR);
    return { message: Messages.ANCHOR_DECODED_DATA_KEY_ERROR, status: false };
  }

  /**
   * The function `checkDecodedPath` checks if a specific key is present in the `decodedData` object and
   * returns a status and message accordingly.
   * @returns an object with two properties: "message" and "status". The "message" property is an empty
   * string if a certain condition is met, otherwise it is set to the value of
   * "Messages.PATH_DECODED_DATA_KEY_ERROR". The "status" property is set to true if the condition is
   * met, otherwise it is set to false.
   */
  private async checkDecodedPath(): Promise<ResponseMessage> {
    if (
      isKeyPresent(
        this.decodedData,
        CHECKSUM_MERKLEPROOF_CHECK_KEYS.path
      )
    ) {
      this.progressCallback(Stages.checkDecodedPath, Messages.PATH_DECODED_DATA_KEY_VALIDATE, true, Messages.PATH_DECODED_DATA_KEY_SUCCESS);
      return { message: Messages.PATH_DECODED_DATA_KEY_SUCCESS, status: true };
    }

    this.progressCallback(Stages.checkDecodedPath, Messages.PATH_DECODED_DATA_KEY_VALIDATE, false, Messages.PATH_DECODED_DATA_KEY_ERROR);
    return { message: Messages.PATH_DECODED_DATA_KEY_ERROR, status: false };
  }

  /**
   * The function checks if a decoded merkle root is present and returns a message and status
   * indicating success or failure.
   * @returns a Promise that resolves to an object with two properties: "message" and "status". The
   * "message" property is a string and the "status" property is a boolean.
   */
  private async checkDecodedMerkleRoot(): Promise<ResponseMessage> {
    if (
      isKeyPresent(
        this.decodedData,
        CHECKSUM_MERKLEPROOF_CHECK_KEYS.merkleRoot
      )
    ) {
      const merkleRootData = getDataFromKey(
        this.decodedData,
        CHECKSUM_MERKLEPROOF_CHECK_KEYS.merkleRoot
      );
      if (merkleRootData?.length && typeof merkleRootData === 'string') {
        this.progressCallback(Stages.checkDecodedMerkleRoot, Messages.MERKLEROOT_DECODED_DATA_KEY_VALIDATE, true, Messages.MERKLEROOT_DECODED_DATA_KEY_SUCCESS);
        return { message: Messages.MERKLEROOT_DECODED_DATA_KEY_SUCCESS, status: true };
      }
    }

    this.progressCallback(Stages.checkDecodedMerkleRoot, Messages.MERKLEROOT_DECODED_DATA_KEY_VALIDATE, false, Messages.MERKLEROOT_DECODED_DATA_KEY_ERROR);
    return { message: Messages.MERKLEROOT_DECODED_DATA_KEY_ERROR, status: false };
  }

  /**
   * The function checks if the target hash is present in the decoded data and returns a status and
   * message accordingly.
   * @returns an object with two properties: "message" and "status". The "message" property is a string
   * and the "status" property is a boolean.
   */
  private async checkDecodedTargetHash(): Promise<ResponseMessage> {
    if (
      isKeyPresent(
        this.decodedData,
        CHECKSUM_MERKLEPROOF_CHECK_KEYS.targetHash
      )
    ) {
      const targetHashData = getDataFromKey(
        this.decodedData,
        CHECKSUM_MERKLEPROOF_CHECK_KEYS.targetHash
      );
      if (targetHashData?.length && typeof targetHashData === 'string') {
        this.progressCallback(Stages.checkDecodedTargetHash, Messages.TARGETHASH_DECODED_DATA_KEY_VALIDATE, true, Messages.TARGETHASH_DECODED_DATA_KEY_SUCCESS);
        return { message: Messages.TARGETHASH_DECODED_DATA_KEY_SUCCESS, status: true };
      }
    }

    this.progressCallback(Stages.checkDecodedTargetHash, Messages.TARGETHASH_DECODED_DATA_KEY_VALIDATE, false, Messages.TARGETHASH_DECODED_DATA_KEY_ERROR);
    return { message: Messages.TARGETHASH_DECODED_DATA_KEY_ERROR, status: false };
  }

  /**
   * Derives the network name from the credential's anchor string. This is a purely
   * local lookup (anchor -> BASE_API + BASE_NETWORK), so it stays available when the
   * blockchain call is skipped for off-chain verification.
   * @returns The network name, or an empty string when the anchor cannot be resolved.
   */
  private resolveNetworkName(): string {
    const anchorParts = getDataFromKey(this.decodedData?.anchors, ['0'])?.split(':') || [];
    const blinkValue = getDataFromKey(anchorParts, ['1']);
    const networkType = getDataFromKey(anchorParts, ['2']);

    if (!blinkValue || !networkType) {
      return '';
    }

    const baseAPIValue = getDataFromKey(BASE_API, blinkValue);
    const baseNetworkValue = getDataFromKey(BASE_NETWORK, networkType);

    if (!baseAPIValue || !baseNetworkValue) {
      return '';
    }

    return `${baseAPIValue}${baseNetworkValue}`;
  }

  /**
   * The function fetchDataFromBlockchainAPI is an asynchronous function that fetches data from a
   * blockchain API and performs various error handling and logging operations.
   * @returns The function `fetchDataFromBlockchainAPI` returns a Promise that resolves to an object
   * with two properties: `message` and `status`.
   */
  private async fetchDataFromBlockchainAPI(): Promise<ResponseMessage> {
    // Fetching the selected anchor from decodedData
    const anchorParts = getDataFromKey(this.decodedData?.anchors, ['0'])?.split(':') || [];
    if (!anchorParts?.length) {
      this.progressCallback(Stages.fetchDataFromBlockchainAPI, Messages.BLOCKCHAIN_DATA_VALIDATE, false, Messages.SELECTED_ANCHOR_RETRIEVAL_ERROR);
      return { message: Messages.SELECTED_ANCHOR_RETRIEVAL_ERROR, status: false };
    }

    // Extracting blinkValue, networkType, and transactionID from anchorParts
    const [blinkValue, networkType, transactionID] = [
      getDataFromKey(anchorParts, ['1']),
      getDataFromKey(anchorParts, ['2']),
      getDataFromKey(anchorParts, ['3'])
    ];

    if (!blinkValue || !networkType || !transactionID) {
      this.progressCallback(Stages.fetchDataFromBlockchainAPI, Messages.BLOCKCHAIN_DATA_VALIDATE, false, Messages.REQUIRED_VALUES_RETRIEVAL_ERROR);
      return { message: Messages.REQUIRED_VALUES_RETRIEVAL_ERROR, status: false };
    }

    // Retrieving baseAPIValue and baseNetworkValue using blinkValue and networkType
    const baseAPIValue = getDataFromKey(BASE_API, blinkValue);
    const baseNetworkValue = getDataFromKey(BASE_NETWORK, networkType);

    if (!baseAPIValue || !baseNetworkValue) {
      this.progressCallback(Stages.fetchDataFromBlockchainAPI, Messages.BLOCKCHAIN_DATA_VALIDATE, false, Messages.BASE_API_OR_NETWORK_RETRIEVAL_ERROR);
      return { message: Messages.BASE_API_OR_NETWORK_RETRIEVAL_ERROR, status: false };
    }

    this.networkName = `${baseAPIValue}${baseNetworkValue}`;

    // Finding the matchedAPI based on baseAPIValue and baseNetworkValue
    const matchedAPI = BLOCKCHAIN_API_LIST.find(api => api.id === this.networkName);

    if (!matchedAPI) {
      this.progressCallback(Stages.fetchDataFromBlockchainAPI, Messages.BLOCKCHAIN_DATA_VALIDATE, false, Messages.NO_MATCHING_API_FOUND_ERROR);
      return { message: Messages.NO_MATCHING_API_FOUND_ERROR, status: false };
    }

    // Retrieving the URL from the matched API and the API key from the runtime config.
    // Keys are never bundled — the consumer supplies them via config.blockchainApiKeys.
    const url = matchedAPI.url;
    const apiKey = matchedAPI.provider ? this.config?.blockchainApiKeys?.[matchedAPI.provider] : undefined;
    // An API key is required only for explorer-backed networks (those with a provider).
    // RPC-node networks have no provider and therefore need no key.
    const requiresApiKey = Boolean(matchedAPI.provider);

    if (!url || (requiresApiKey && !apiKey)) {
      this.progressCallback(Stages.fetchDataFromBlockchainAPI, Messages.BLOCKCHAIN_DATA_VALIDATE, false, Messages.URL_OR_APIKEY_RETRIEVAL_ERROR);
      return { message: Messages.URL_OR_APIKEY_RETRIEVAL_ERROR, status: false };
    }

    // Building the final URL using buildTransactionUrl method
    const finalUrl = await this.buildTransactionUrl(url, apiKey ?? '', transactionID, matchedAPI.chainId);

    try {
      // RPC-node networks (matchedAPI.rpc === true) are queried over web3.js JSON-RPC (HTTP POST);
      // explorer-backed networks use the REST API (HTTP GET) via the built finalUrl.
      if (matchedAPI.rpc) {
        // Fetching data using the RPC URL using WEB3 js
        const web3 = new Web3(new Web3.providers.HttpProvider(`${matchedAPI.url}`));
        this.blockchainApiResponse = await web3.eth.getTransaction(transactionID);
      } else {
        // Fetching data from the API using finalUrl
        this.blockchainApiResponse = await fetchExplorerTransaction(finalUrl);
      }
    } catch (error) {
      // "Not found" only when the lookup itself worked; otherwise say the explorer was unreachable.
      const reason = matchedAPI.rpc || error instanceof TransactionMissingError
        ? Messages.TRANSACTION_NOT_FOUND_ERROR
        : Messages.BLOCKCHAIN_LOOKUP_FAILED_ERROR;
      this.progressCallback(Stages.fetchDataFromBlockchainAPI, Messages.BLOCKCHAIN_DATA_VALIDATE, false, reason);
      return { message: reason, status: false };
    }

    // Explorer APIs (Etherscan/Polygonscan) reply HTTP 200 with { status: "0", message: "NOTOK", result }
    // on failure (invalid/expired key, rate limit, deprecated endpoint, etc.). A non-empty body is NOT
    // proof of success, so detect and reject the error envelope explicitly.
    const apiError = this.isBlockchainApiError(this.blockchainApiResponse);
    if (apiError) {
      this.progressCallback(Stages.fetchDataFromBlockchainAPI, Messages.BLOCKCHAIN_DATA_VALIDATE, false, apiError);
      return { message: apiError, status: false };
    }

    if (!isEmpty(this.blockchainApiResponse)) {
      this.progressCallback(Stages.fetchDataFromBlockchainAPI, Messages.BLOCKCHAIN_DATA_VALIDATE, true, Messages.DATA_FETCHED_SUCCESS);
      return { message: Messages.DATA_FETCHED_SUCCESS, status: true };
    }

    this.progressCallback(Stages.fetchDataFromBlockchainAPI, Messages.BLOCKCHAIN_DATA_VALIDATE, false, Messages.DATA_FETCHED_ERROR);
    return { message: Messages.DATA_FETCHED_ERROR, status: false };
  }

  /**
   * Detects an explorer-API error envelope ({ status: "0" } or { message: "NOTOK" }).
   * @param response - The raw response returned by the blockchain explorer API.
   * @returns A human-readable error reason when the response is an error envelope, otherwise null.
   */
  private isBlockchainApiError(response: any): string | null {
    if (!response || typeof response !== 'object') {
      return null;
    }
    const isError = `${response.status}` === '0' || response.message === 'NOTOK';
    if (!isError) {
      return null;
    }
    // Prefer the explorer's own message (e.g. "deprecated V1 endpoint") when present.
    const detail = typeof response.result === 'string' ? response.result : '';
    return detail ? `${Messages.BLOCKCHAIN_API_ERROR_RESPONSE} ${detail}` : Messages.BLOCKCHAIN_API_ERROR_RESPONSE;
  }

  /**
   * The function `verifyMerkleProof` takes in decoded data and verifies the Merkle proof by calculating
   * the hash and comparing it with the Merkle root.
   * @param {any} decodedData - The `decodedData` parameter is an object that contains the following
   * properties:
   * @returns The function `verifyMerkleProof` returns an object with two properties: `message` and
   * `status`. The `message` property contains a string message indicating whether the calculated hash
   * matches with the merkle root or not. The `status` property is a boolean value indicating whether the
   * merkle proof is verified or not.
   */
  private async verifyMerkleRootHash(): Promise<ResponseMessage> {
    const targetHash = getDataFromKey(
      this.decodedData,
      CHECKSUM_MERKLEPROOF_CHECK_KEYS.targetHash
    );
    const merkleRoot = getDataFromKey(
      this.decodedData,
      CHECKSUM_MERKLEPROOF_CHECK_KEYS.merkleRoot
    );
    const path = getDataFromKey(
      this.decodedData,
      CHECKSUM_MERKLEPROOF_CHECK_KEYS.path
    );

    if (!targetHash?.length || !merkleRoot?.length) {
      this.isMerkleProofVerified = false;
      this.progressCallback(Stages.verifyMerkleProof, Messages.MERKLE_PROOF_VALIDATE, false, Messages.MERKLEROOT_DECODED_DATA_KEY_ERROR);
      return { message: Messages.MERKLEROOT_DECODED_DATA_KEY_ERROR, status: this.isMerkleProofVerified };
    }

    let currentHash = targetHash;

    for (const proofElement of path) {
      if (proofElement?.left) {
        const concatenatedHash = proofElement?.left + currentHash;
        const buffer = Buffer.from(concatenatedHash, BUFFER_ENCODING_TYPE);
        currentHash = await this.calculateHash(buffer);
      } else if (proofElement?.right) {
        const concatenatedHash = currentHash + proofElement?.right;
        const buffer = Buffer.from(concatenatedHash, BUFFER_ENCODING_TYPE);
        currentHash = await this.calculateHash(buffer);
      }
    }

    this.isMerkleProofVerified = currentHash === merkleRoot;

    if (!this.isMerkleProofVerified) {
      this.progressCallback(Stages.verifyMerkleProof, Messages.MERKLE_PROOF_VALIDATE, false, Messages.CALCULATED_HASH_DIFFER_FROM_MERKLEROOT);
      logger(Messages.CALCULATED_HASH_DIFFER_FROM_MERKLEROOT, "error");
    }

    this.progressCallback(
      Stages.verifyMerkleProof,
      Messages.MERKLE_PROOF_VALIDATE,
      this.isMerkleProofVerified,
      this.isMerkleProofVerified
        ? Messages.CALCULATED_HASH_MATCHES_WITH_MERKLEROOT
        : Messages.CALCULATED_HASH_DIFFER_FROM_MERKLEROOT
    );
    return {
      message: this.isMerkleProofVerified
        ? Messages.CALCULATED_HASH_MATCHES_WITH_MERKLEROOT
        : Messages.CALCULATED_HASH_DIFFER_FROM_MERKLEROOT,
      status: this.isMerkleProofVerified
    };
  }

  /**
   * The function builds a transaction URL by concatenating the base URL, endpoint, and query parameters.
   * @param {string} url - The `url` parameter is the base URL of the API endpoint you want to call. It
   * should be a string representing the URL of the API server.
   * @param {string} apiKey - The `apiKey` parameter is a string that represents the API key required to
   * access the API endpoint. This key is used to authenticate the user and ensure that only authorized
   * users can access the endpoint.
   * @param {string} transactionID - The `transactionID` parameter is a string that represents the hash
   * of a transaction in the Ethereum blockchain.
   * @param {number} chainid - The `chainid` parameter is the numeric chain identifier required by the
   * Etherscan v2 multichain API to target the correct network.
   * @returns a string that represents the complete transaction URL.
   */
  private async buildTransactionUrl(url: string, apiKey: string, transactionID: string, chainid: number): Promise<string> {
    const endpoint = "api?module=proxy&action=eth_getTransactionByHash";
    const queryParams = `&apikey=${apiKey}&txhash=${transactionID}&chainid=${chainid}`;

    return `${url}${endpoint}${queryParams}`;
  }

  /**
   * The function calculates the SHA256 hash of a given buffer of data.
   * @param {Buffer} data - The `data` parameter is of type `Buffer`, which is a binary data buffer. It
   * is the input data for which you want to calculate the hash.
   * @returns The calculateHash function returns a Promise that resolves to a string.
   */
  private async calculateHash(data: Buffer): Promise<string> {
    return sha256(data);
  }

  /**
 * The function creates a response object with a message, status, and network name, and calls a
 * progress callback function.
 * @param {Stages} stage - The stage parameter is of type Stages. It represents the current stage of
 * the process.
 * @param {string} message - A string that represents the response message.
 * @param {boolean} status - The `status` parameter is a boolean value indicating the success or
 * failure of the operation.
 * @param {string} networkName - The `networkName` parameter is a string that represents the name of
 * the network. It is used as a property in the returned object.
 * @returns an object with three properties: "message" (string), "status" (boolean), and "networkName"
 * (string).
 */
  private createResponse(stage: Stages, message: string, status: boolean, networkName: string): CreateResponse {
    this.progressCallback(stage, message, status, status ? Messages.DATA_INTEGRITY_CHECK_SUCCESS : Messages.DATA_INTEGRITY_CHECK_FAILED);
    return { message, status, networkName };
  }
}
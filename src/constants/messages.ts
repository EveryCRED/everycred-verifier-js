export enum Messages {
  VERIFICATION_SUCCESS = "Verification Successful",
  VERIFICATION_FAILED = "Verification Failed",

  TYPE_KEY_VALIDATE = "Validate Credential type",
  TYPE_KEY_SUCCESS = "Credential type key is present in the credential with valid data.",
  TYPE_KEY_ERROR = "Credential type key is not present or having invalid data in the credential.",

  CONTEXT_KEY_VALIDATE = "Validate Credential @context",
  CONTEXT_KEY_SUCCESS = "Credential @context key is present in the credential with valid data.",
  CONTEXT_KEY_ERROR = "Credential @context key is not present or having invalid data in the credential.",

  ID_KEY_VALIDATE = "Validate Credential id",
  ID_KEY_SUCCESS = "Credential id key is present in the credential with valid data.",
  ID_KEY_ERROR = "Credential id key is not present or having invalid data in the credential.",

  CREDENTIAL_SUBJECT_KEY_VALIDATE = "Validate Credential credentialSubject",
  CREDENTIAL_SUBJECT_KEY_SUCCESS = "credentialSubject key is present in the certificate with valid data.",
  CREDENTIAL_SUBJECT_KEY_ERROR = "credentialSubject key is not present or having invalid data in the credential.",

  ISSUER_KEY_VALIDATE = "Validate Credential issuer",
  ISSUER_KEY_SUCCESS = "issuer key is present in the certificate with valid data.",
  ISSUER_KEY_ERROR = "issuer key is not present or having invalid data in the credential.",

  CREDENTIALS_VALIDATION = "Credentials validation",
  CREDENTIALS_VALIDATION_SUCCESS = "Credentials validation succeeded",
  CREDENTIALS_VALIDATION_FAILED = "Credentials validation failed",

  CREDENTIAL_VALIDATION = "Credential validation",
  CREDENTIAL_VALIDATION_SUCCESS = "Credential validation succeeded",
  CREDENTIAL_VALIDATION_FAILED = "Credential validation failed",

  PROOF_KEY_VALIDATE = "Validate Credential proof",
  PROOF_KEY_SUCCESS = "Credential proof key is present in the credential with valid data.",
  PROOF_KEY_ERROR = "Credential proof key is not present or having invalid data in the credential.",

  ISSUANCE_DATE_KEY_VALIDATE = "Validate issuance date",
  ISSUANCE_DATE_KEY_SUCCESS = "Credential issuance date key is present in the credential with valid data.",
  ISSUANCE_DATE_KEY_ERROR = "Credential issuance date key is not present or having invalid data in the credential.",

  ISSUER_VALIDATION = 'Issuer validation',
  ISSUER_VALIDATION_SUCCESS = 'Issuer validation succeeded',
  ISSUER_VALIDATION_FAILED = 'Issuer validation failed',

  FETCHING_ISSUER_PROFILE = "Fetching issuer validation started",
  FETCHING_ISSUER_PROFILE_SUCCESS = "Issuer profile details fetched successfully.",
  FETCHING_ISSUER_PROFILE_ERROR = "Error while fetching issuer profile details",

  CONTEXT_ISSUER_PROFILE_KEY_VALIDATE = "Validate issuer profile information @context",
  CONTEXT_ISSUER_PROFILE_KEY_SUCCESS = "@context key is present in the issuer profile information with valid data.",
  CONTEXT_ISSUER_PROFILE_KEY_ERROR = "Credential @context key is not present or having invalid data in the issuer profile information.",

  TYPE_ISSUER_PROFILE_KEY_VALIDATE = "Validate issuer profile information type",
  TYPE_ISSUER_PROFILE_KEY_SUCCESS = "type key is present in the issuer profile information with valid data.",
  TYPE_ISSUER_PROFILE_KEY_ERROR = "type key is not present or having invalid data in the issuer profile information.",

  ID_ISSUER_PROFILE_KEY_VALIDATE = "Validate issuer profile information id",
  ID_ISSUER_PROFILE_KEY_SUCCESS = "id key is present in the issuer profile information with valid data.",
  ID_ISSUER_PROFILE_KEY_ERROR = "id key is not present or having invalid data in the issuer profile information.",

  NAME_ISSUER_PROFILE_KEY_VALIDATE = "Validate issuer profile information name",
  NAME_ISSUER_PROFILE_KEY_SUCCESS = "name key is present in the issuer profile information with valid data.",
  NAME_ISSUER_PROFILE_KEY_ERROR = "name key is not present or having invalid data in the issuer profile information.",

  EMAIL_ISSUER_PROFILE_KEY_VALIDATE = "Validate issuer profile information email",
  EMAIL_ISSUER_PROFILE_KEY_SUCCESS = "email key is present in the issuer profile information with valid data.",
  EMAIL_ISSUER_PROFILE_KEY_ERROR = "email key is not present or having invalid data in the issuer profile information.",

  REVOCATION_LIST_ISSUER_PROFILE_KEY_VALIDATE = "Validate issuer profile information revocationList",
  REVOCATION_LIST_ISSUER_PROFILE_KEY_SUCCESS = "revocationList key is present in the issuer profile information with valid data.",
  REVOCATION_LIST_ISSUER_PROFILE_KEY_ERROR = "revocationList key is not present or having invalid data in the issuer profile information.",

  PUBLIC_KEY_ISSUER_PROFILE_KEY_VALIDATE = "Validate issuer profile information publicKey",
  PUBLIC_KEY_ISSUER_PROFILE_KEY_SUCCESS = "publicKey key is present in the issuer profile information with valid data.",
  PUBLIC_KEY_ISSUER_PROFILE_KEY_ERROR = "publicKey key is not present or having invalid data in the issuer profile information.",

  VERIFICATION_METHOD_VALIDATE = "Validate issuer profile verification method.",
  VERIFICATION_METHOD_SUCCESS = "Issuer profile verificationMethod is present with a valid publicKeyJwk.",
  VERIFICATION_METHOD_ERROR = "Issuer profile verificationMethod is missing or has no valid publicKeyJwk.",
  VERIFICATION_METHOD_NOT_FOUND = "No matching verificationMethod found in the issuer profile for the credential key reference.",
  UNSUPPORTED_JWK_ALGORITHM = "Unsupported public key algorithm in the issuer profile verificationMethod.",
  KEY_ISSUER_BINDING_ERROR = "The credential key reference (kid) or verificationMethod controller does not belong to the issuer DID.",
  ALG_KEY_MISMATCH = "The JWT 'alg' header does not match the type of the issuer public key resolved for verification.",

  FETCHING_REVOCATION_LIST_ISSUER_PROFILE = "Fetching revocation list started",
  FETCHING_REVOCATION_LIST_ISSUER_PROFILE_SUCCESS = "Fetching revocation list details successfully.",
  FETCHING_REVOCATION_LIST_ISSUER_PROFILE_ERROR = "Error while fetching revocation list",
  REVOCATION_LIST_FETCH_ERROR = "The issuer profile declares a revocation list but it could not be fetched from the declared URL.",

  REVOCATION_STATUS_VALIDATION = 'Revocation status validation',

  OFFLINE_STATUS_CHECK = "Offline status check",
  SKIP_REVOCATION_STATUS_CHECK = "Skip revocation status check",

  CONTEXT_REVOCATION_LIST_KEY_VALIDATE = "Validate revocation list @context",
  CONTEXT_REVOCATION_LIST_KEY_SUCCESS = "@context key is present in the revocation list with valid data.",
  CONTEXT_REVOCATION_LIST_KEY_ERROR = "@context key is not present or having invalid data in the revocation list.",

  TYPE_REVOCATION_LIST_KEY_VALIDATE = "Validate revocation list type",
  TYPE_REVOCATION_LIST_KEY_SUCCESS = "type key is present in the revocation list with valid data.",
  TYPE_REVOCATION_LIST_KEY_ERROR = "type key is not present or having invalid data in the revocation list.",

  ID_REVOCATION_LIST_KEY_VALIDATE = "Validate revocation list id",
  ID_REVOCATION_LIST_KEY_SUCCESS = "id key is present in the revocation list with valid data.",
  ID_REVOCATION_LIST_KEY_ERROR = "id key is not present or having invalid data in the revocation list.",

  ISSUER_REVOCATION_LIST_KEY_VALIDATE = "Validate revocation list issuer",
  ISSUER_REVOCATION_LIST_KEY_SUCCESS = "issuer key is present in the revocation list with valid data.",
  ISSUER_REVOCATION_LIST_KEY_ERROR = "issuer key is not present or having invalid data in the revocation list.",

  REVOKED_ASSERTIONS_REVOCATION_LIST_KEY_VALIDATE = "Validate revocation list revokedAssertions",
  REVOKED_ASSERTIONS_REVOCATION_LIST_KEY_SUCCESS = "revokedAssertions key is present in the revocation list with valid data.",
  REVOKED_ASSERTIONS_REVOCATION_LIST_KEY_ERROR = "revokedAssertions key is not present or having invalid data in the revocation list.",

  VALID_UNTIL_DATE_KEY_VALIDATE = "Validate Credential validUntil",
  VALID_UNTIL_DATE_KEY_SUCCESS = "validUntil key is present in the credential with valid data.",
  VALID_UNTIL_DATE_KEY_ERROR = "The credential expired on",

  VALID_FROM_DATE_KEY_VALIDATE = "Validate Credential validFrom",
  VALID_FROM_DATE_KEY_SUCCESS = "validFrom key is present in the credential with valid data.",
  VALID_FROM_DATE_KEY_ERROR = "This credential is currently inactive and will be valid from",

  REVOCATION_STATUS_CHECK_SUCCESS = "Credential is valid and not revoked.",
  REVOCATION_STATUS_CHECK_FAILED = "Revocation status check failed",

  FETCHING_NORMALIZED_DECODED_DATA = "Fetching normalized and decoded data started",
  FETCHING_NORMALIZED_DECODED_DATA_SUCCESS = "Fetched normalized and decoded data successfully.",
  FETCHING_NORMALIZED_DECODED_DATA_ERROR = "Error while fetching normalized and decoded data",

  ANCHOR_DECODED_DATA_KEY_VALIDATE = "Validate decoded data anchors",
  ANCHOR_DECODED_DATA_KEY_SUCCESS = "anchors key is present with valid data.",
  ANCHOR_DECODED_DATA_KEY_ERROR = "anchors key is not present or having invalid data list.",

  PATH_DECODED_DATA_KEY_VALIDATE = "Validate decoded data path",
  PATH_DECODED_DATA_KEY_SUCCESS = "path key is present with valid data.",
  PATH_DECODED_DATA_KEY_ERROR = "path key is not present or having invalid data list.",

  MERKLEROOT_DECODED_DATA_KEY_VALIDATE = "Validate decoded data merkleRoot",
  MERKLEROOT_DECODED_DATA_KEY_SUCCESS = "merkleRoot key is present with valid data.",
  MERKLEROOT_DECODED_DATA_KEY_ERROR = "merkleRoot key is not present or having invalid data list.",

  TARGETHASH_DECODED_DATA_KEY_VALIDATE = "Validate decoded data targetHash",
  TARGETHASH_DECODED_DATA_KEY_SUCCESS = "targetHash key is present with valid data.",
  TARGETHASH_DECODED_DATA_KEY_ERROR = "targetHash key is not present or having invalid data list.",

  BLOCKCHAIN_DATA_VALIDATE = "Validate data retrieval from Blockchain API.",
  SELECTED_ANCHOR_RETRIEVAL_ERROR = "Failed to retrieve selected anchor.",
  REQUIRED_VALUES_RETRIEVAL_ERROR = "Failed to retrieve required values from the selected anchor.",
  BASE_API_OR_NETWORK_RETRIEVAL_ERROR = "Failed to retrieve base API or base network value.",
  NO_MATCHING_API_FOUND_ERROR = "No matching API found.",
  URL_OR_APIKEY_RETRIEVAL_ERROR = "Failed to retrieve URL or API key from the matched API.",
  TRANSACTION_NOT_FOUND_ERROR = "Transaction not found.",
  BLOCKCHAIN_LOOKUP_FAILED_ERROR = "Could not reach the blockchain explorer. Please try again.",
  DATA_FETCHED_ERROR = "Failed to fetch data from the blockchain API.",
  DATA_FETCHED_SUCCESS = "Data successfully fetched from the blockchain API.",
  BLOCKCHAIN_API_ERROR_RESPONSE = "Blockchain API returned an error response (NOTOK).",

  MERKLE_PROOF_VALIDATE = 'Validate Merkleproof',
  CALCULATED_HASH_DIFFER_FROM_MERKLEROOT = "The calculated hash does not match the provided merkleRoot.",
  CALCULATED_HASH_MATCHES_WITH_MERKLEROOT = "The calculated hash matches the provided merkleRoot.",

  VALIDATE_TARGET_HASH = 'Validate target hash',
  CALCULATED_HASH_DIFFER_FROM_TARGETHASH = "The calculated hash does not match the provided targetHash.",
  CALCULATED_HASH_MATCHES_WITH_TARGETHASH = "The calculated hash matches the provided targetHash.",

  SIGNATURE_VERIFICATION = "Signature Verification",
  SIGNATURE_VERIFICATION_FAILED = "Signature Verification failed.",
  SIGNATURE_VERIFICATION_SUCCESS = "Signature Verification successful.",

  DATA_INTEGRITY_CHECK = "Data Integrity Check",
  DATA_INTEGRITY_CHECK_SUCCESS = "Data Integrity Check successful.",
  DATA_INTEGRITY_CHECK_FAILED = "Data Integrity Check failed.",

  BLOCKCHAIN_VALIDATION_SKIPPED = "Blockchain validation skipped",

  /**
   * SD Credential Verification Messages
   */
  INVALID_OBJECT = "Invalid SD credential: must be an object",
  INVALID_FORMAT = "Invalid format: expected 'vc+ld+sd_jwt', got '{{received}}'",
  INVALID_CREDENTIAL = "Invalid credential: must be a JWT string",
  INVALID_DISCLOSURES = "Invalid disclosures: must be an array",
  INVALID_ISSUER = "Invalid issuer: must be a string",
  INVALID_ISSUED_AT = "Invalid issued_at: must be a string",
  INVALID_JWT_TOKEN = "Invalid JWT token: must be a non-empty string",

  VALID_SD_CREDENTIAL_FORMAT_AND_STRUCTURE_SUCCESS = "SD credential format and structure validation succeeded",
  VALID_SD_CREDENTIAL_FORMAT_AND_STRUCTURE_FAILED = "SD credential format and structure validation failed",
  VALID_SD_CREDENTIAL_JWT_TOKEN_SUCCESS = "SD credential JWT token validation succeeded",
  VALID_SD_CREDENTIAL_JWT_TOKEN_FAILED = "SD credential JWT token validation failed",

  JWT_TOKEN_PARSING_FAILED = "Invalid JWT token: parsing failed",
  JWT_TOKEN_PARSING_SUCCESS = "JWT token parsing succeeded",

}
import { logger } from "./logger";

const MAX_ATTEMPTS = 3;
const TIMEOUT_MS = 10000;
const BASE_DELAY_MS = 500;

/** Error envelopes worth retrying. Others (bad key, old endpoint) will not fix themselves. */
const TRANSIENT_API_ERROR = /rate limit|timeout|busy|temporarily/i;

/** The explorer answered, but does not have the transaction (`result: null`). */
export class TransactionMissingError extends Error {
  constructor() {
    super("Explorer returned no transaction");
    this.name = "TransactionMissingError";
  }
}

/**
 * GETs a transaction from a block explorer, retrying failures that can clear up:
 * network errors, timeouts, non-2xx, empty or non-JSON bodies, rate limits and a
 * null result.
 *
 * Returns the parsed body, including a non-retryable `NOTOK` envelope so the
 * caller can report the explorer's own reason. Throws once attempts run out.
 *
 * The URL carries the API key, so it must never be logged.
 */
export async function fetchExplorerTransaction(url: string): Promise<any> {
  let lastError: unknown;

  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
    // AbortSignal.timeout() is missing on some runtimes (React Native), so use a controller.
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);

    try {
      const response = await fetch(url, { signal: controller.signal });
      if (!response.ok) {
        throw new Error(`Explorer replied HTTP ${response.status}`);
      }

      const body: any = await response.json();
      if (`${body?.status}` === "0" || body?.message === "NOTOK") {
        const isTransient = TRANSIENT_API_ERROR.test(`${body.result} ${body.message}`);
        if (!isTransient || attempt === MAX_ATTEMPTS) return body;
        throw new Error(`Explorer error: ${body.result}`);
      }
      if (!body?.result) {
        throw new TransactionMissingError();
      }
      return body;
    } catch (error) {
      lastError = error;
      logger(`Explorer lookup attempt ${attempt}/${MAX_ATTEMPTS} failed: ${error}`, "error");
    } finally {
      clearTimeout(timer);
    }

    if (attempt < MAX_ATTEMPTS) {
      await new Promise((resolve) => setTimeout(resolve, BASE_DELAY_MS * 2 ** (attempt - 1)));
    }
  }

  throw lastError;
}

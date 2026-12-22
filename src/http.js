// Runs one request with a time limit that also covers reading the body, and
// retries when the connection stalls or drops. "read" handles the response.
export async function request(fetcher, url, options, read, { timeout = 10000, attempts = 3 } = {}) {
  for (let attempt = 1; ; attempt++) {
    try {
      return await read(await fetcher(url, { ...options, signal: AbortSignal.timeout(timeout) }));
    } catch (err) {
      const connection = err instanceof TypeError || err.name === "TimeoutError" || err.name === "AbortError";
      if (!connection || attempt === attempts) throw err.name === "TimeoutError" ? new Error(`No answer from ${new URL(url).host}. Try again.`) : err;
    }
  }
}

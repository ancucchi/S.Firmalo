declare const __APP_BUILD_DATE__: string | undefined;

/**
 * Versione corrente dell'applicazione (incrementare di 0.1 ad ogni miglioria: 1.4 -> 1.5 -> ...).
 */
export const APP_VERSION = '1.5';

/**
 * Data di generazione dell'ultima build/versione.
 */
export const APP_BUILD_DATE: string =
  typeof __APP_BUILD_DATE__ !== 'undefined' && __APP_BUILD_DATE__
    ? __APP_BUILD_DATE__
    : new Intl.DateTimeFormat('it-IT', {
        day: '2-digit',
        month: '2-digit',
        year: 'numeric',
      }).format(new Date());

export const GITHUB_REPO_URL = 'https://github.com/ancucchi/S.Firmalo';

/**
 * AegisOps Software License & Compliance Risk Enricher
 * Resolves accurate SPDX licenses and compliance classifications (Permissive, Copyleft, Unknown)
 * for open-source software components across npm, PyPI, Go, Cargo, and Maven.
 */

export type LicenseRisk = 'permissive' | 'copyleft' | 'unknown';

export interface LicenseResolution {
  license: string;
  licenseRisk: LicenseRisk;
}

// Built-in high-performance dictionary for the most widespread open-source packages
export const KNOWN_PACKAGE_LICENSES: Record<string, string> = {
  // Top npm runtime & dev packages
  express: 'MIT',
  lodash: 'MIT',
  react: 'MIT',
  'react-dom': 'MIT',
  uuid: 'MIT',
  axios: 'MIT',
  chalk: 'MIT',
  commander: 'MIT',
  debug: 'MIT',
  ms: 'MIT',
  dotenv: 'BSD-2-Clause',
  jsonwebtoken: 'MIT',
  morgan: 'MIT',
  multer: 'MIT',
  cors: 'MIT',
  'body-parser': 'MIT',
  'cookie-parser': 'MIT',
  glob: 'ISC',
  semver: 'ISC',
  tslib: '0BSD',
  typescript: 'Apache-2.0',
  winston: 'MIT',
  helmet: 'MIT',
  validator: 'MIT',
  moment: 'MIT',
  dayjs: 'MIT',
  'date-fns': 'MIT',
  rxjs: 'Apache-2.0',
  zod: 'MIT',
  yargs: 'MIT',
  ws: 'MIT',
  'socket.io': 'MIT',
  bcrypt: 'MIT',
  bcryptjs: 'MIT',
  'crypto-js': 'MIT',
  jwa: 'MIT',
  jws: 'MIT',
  supertest: 'MIT',
  mocha: 'MIT',
  jest: 'MIT',
  cypress: 'MIT',
  yaml: 'ISC',
  tar: 'ISC',
  minimist: 'MIT',
  'brace-expansion': 'MIT',
  'concat-map': 'MIT',
  'balanced-match': 'MIT',
  inherits: 'ISC',
  'safe-buffer': 'MIT',
  'string_decoder': 'MIT',
  'readable-stream': 'MIT',
  'path-to-regexp': 'MIT',
  'raw-body': 'MIT',
  statuses: 'MIT',
  unpipe: 'MIT',
  'utils-merge': 'MIT',
  vary: 'MIT',
  'content-type': 'MIT',
  'content-disposition': 'MIT',
  cookie: 'MIT',
  depd: 'MIT',
  destroy: 'MIT',
  encodeurl: 'MIT',
  'escape-html': 'MIT',
  etag: 'MIT',
  finalhandler: 'MIT',
  fresh: 'MIT',
  'merge-descriptors': 'MIT',
  methods: 'MIT',
  'on-finished': 'MIT',
  parseurl: 'MIT',
  'range-parser': 'MIT',
  send: 'MIT',
  'serve-static': 'MIT',
  setprototypeof: 'ISC',
  toidentifier: 'MIT',
  'type-is': 'MIT',
  accepts: 'MIT',
  bytes: 'MIT',
  'http-errors': 'MIT',
  'iconv-lite': 'MIT',
  'safer-buffer': 'MIT',
  negotiator: 'MIT',
  mime: 'MIT',
  'mime-types': 'MIT',
  'mime-db': 'MIT',
  forwarded: 'MIT',
  'ipaddr.js': 'MIT',
  'ee-first': 'MIT',
  'media-typer': 'MIT',
  mysql: 'MIT',
  mysql2: 'MIT',
  pg: 'MIT',
  sqlite3: 'BSD-3-Clause',
  sequelize: 'MIT',
  prisma: 'Apache-2.0',
  typeorm: 'MIT',
  mongoose: 'MIT',
  redis: 'MIT',
  ioredis: 'MIT',
  cheerio: 'MIT',
  puppeteer: 'Apache-2.0',
  next: 'MIT',
  webpack: 'MIT',
  vite: 'MIT',
  esbuild: 'MIT',
  postcss: 'MIT',
  tailwindcss: 'MIT',

  // Top PyPI packages
  requests: 'Apache-2.0',
  urllib3: 'MIT',
  certifi: 'MPL-2.0',
  charset_normalizer: 'MIT',
  'charset-normalizer': 'MIT',
  idna: 'BSD-3-Clause',
  cryptography: 'Apache-2.0',
  flask: 'BSD-3-Clause',
  django: 'BSD-3-Clause',
  numpy: 'BSD-3-Clause',
  pandas: 'BSD-3-Clause',
  scipy: 'BSD-3-Clause',
  pydantic: 'MIT',
  pytest: 'MIT',
  six: 'MIT',
  click: 'BSD-3-Clause',
  jinja2: 'BSD-3-Clause',
  werkzeug: 'BSD-3-Clause',
  itsdangerous: 'BSD-3-Clause',
  markupsafe: 'BSD-3-Clause',
  setuptools: 'MIT',
  wheel: 'MIT',
  pip: 'MIT',
  sqlalchemy: 'MIT',
  boto3: 'Apache-2.0',
  botocore: 'Apache-2.0',
  pyyaml: 'MIT',
  colorama: 'BSD-3-Clause',
  tqdm: 'MPL-2.0',
  fastapi: 'MIT',
  starlette: 'BSD-3-Clause',
  uvicorn: 'BSD-3-Clause',
  httpx: 'BSD-3-Clause',
  gunicorn: 'MIT',
  celery: 'BSD-3-Clause',
};

// In-memory cache for resolved remote licenses
const licenseCache = new Map<string, LicenseResolution>();

export class LicenseEnricher {
  /**
   * Classify SPDX license string into compliance risk categories
   */
  public static classifyLicenseRisk(licenseString: string): LicenseRisk {
    if (!licenseString || licenseString === 'Unknown' || licenseString.toLowerCase() === 'unknown') {
      return 'unknown';
    }

    const lic = licenseString.toLowerCase();

    // Copyleft / Restrictive licenses
    if (/gpl|agpl|lgpl|mpl|epl|cddl|sspl|eupl|osl|sleepycat/i.test(lic)) {
      return 'copyleft';
    }

    // Permissive commercial-friendly licenses
    if (/mit|apache|bsd|isc|unlicense|cc0|python|zlib|artistic|0bsd|blueoak/i.test(lic)) {
      return 'permissive';
    }

    return 'unknown';
  }

  /**
   * Resolve license for a single component by checking local dictionary,
   * in-memory cache, and falling back to public package registry APIs.
   */
  public static async resolveLicense(
    name: string,
    version?: string,
    ecosystem: string = 'npm'
  ): Promise<LicenseResolution> {
    const cleanName = (name || '').toLowerCase().trim();
    const cacheKey = `${ecosystem.toLowerCase()}:${cleanName}`;

    // 1. Check in-memory cache
    if (licenseCache.has(cacheKey)) {
      return licenseCache.get(cacheKey)!;
    }

    // 2. Check built-in high-performance dictionary
    if (KNOWN_PACKAGE_LICENSES[cleanName]) {
      const spdx = KNOWN_PACKAGE_LICENSES[cleanName];
      const res: LicenseResolution = {
        license: spdx,
        licenseRisk: this.classifyLicenseRisk(spdx),
      };
      licenseCache.set(cacheKey, res);
      return res;
    }

    // 3. Remote Registry Resolution
    try {
      if (ecosystem.toLowerCase() === 'npm') {
        const url = `https://registry.npmjs.org/${encodeURIComponent(cleanName)}`;
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 3500);

        const resp = await fetch(url, {
          signal: controller.signal,
          headers: { Accept: 'application/json' },
        });
        clearTimeout(timeout);

        if (resp.ok) {
          const data = (await resp.json()) as any;
          let lic = '';

          // Look up specific version license if available
          if (version && data.versions && data.versions[version]) {
            const vObj = data.versions[version];
            lic = this.extractLicenseFromObject(vObj.license || vObj.licenses);
          }

          // Fallback to top-level package license
          if (!lic && data.license) {
            lic = this.extractLicenseFromObject(data.license);
          }

          if (lic) {
            const res: LicenseResolution = {
              license: lic,
              licenseRisk: this.classifyLicenseRisk(lic),
            };
            licenseCache.set(cacheKey, res);
            return res;
          }
        }
      } else if (ecosystem.toLowerCase() === 'pypi') {
        const url = `https://pypi.org/pypi/${encodeURIComponent(cleanName)}/json`;
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 3500);

        const resp = await fetch(url, { signal: controller.signal });
        clearTimeout(timeout);

        if (resp.ok) {
          const data = (await resp.json()) as any;
          let lic = data.info?.license?.trim();

          // Check Trove classifiers if license field is generic or empty
          if (!lic || lic.length > 50 || lic.toLowerCase().includes('see license')) {
            const classifiers = Array.isArray(data.info?.classifiers) ? data.info.classifiers : [];
            const licenseClassifier = classifiers.find((c: string) => c.startsWith('License :: OSI Approved :: '));
            if (licenseClassifier) {
              lic = licenseClassifier.replace('License :: OSI Approved :: ', '').trim();
            }
          }

          if (lic && lic !== 'UNKNOWN') {
            const cleanLic = this.normalizeSpdx(lic);
            const res: LicenseResolution = {
              license: cleanLic,
              licenseRisk: this.classifyLicenseRisk(cleanLic),
            };
            licenseCache.set(cacheKey, res);
            return res;
          }
        }
      } else if (ecosystem.toLowerCase() === 'cargo') {
        const url = `https://crates.io/api/v1/crates/${encodeURIComponent(cleanName)}`;
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 3500);

        const resp = await fetch(url, {
          signal: controller.signal,
          headers: { 'User-Agent': 'AegisOps-Security-Scanner' },
        });
        clearTimeout(timeout);

        if (resp.ok) {
          const data = (await resp.json()) as any;
          const lic = data.crate?.license || data.versions?.[0]?.license;
          if (lic) {
            const res: LicenseResolution = {
              license: lic,
              licenseRisk: this.classifyLicenseRisk(lic),
            };
            licenseCache.set(cacheKey, res);
            return res;
          }
        }
      }
    } catch {
      // Network timeout or registry unreachable
    }

    // Default fallback if unresolved
    const fallback: LicenseResolution = {
      license: 'Unknown',
      licenseRisk: 'unknown',
    };
    licenseCache.set(cacheKey, fallback);
    return fallback;
  }

  /**
   * Batch enrich components array with concurrency throttle
   */
  public static async enrichComponents<
    T extends { name: string; version: string; ecosystem: string; license: string; licenseRisk: string },
  >(components: T[], concurrency: number = 15): Promise<T[]> {
    const results: T[] = [...components];

    // Partition into chunks for bounded concurrency
    for (let i = 0; i < results.length; i += concurrency) {
      const chunk = results.slice(i, i + concurrency);
      await Promise.all(
        chunk.map(async (comp) => {
          // If already has valid license other than 'Unknown', simply ensure licenseRisk is accurate
          if (comp.license && comp.license !== 'Unknown' && comp.license !== 'UNKNOWN') {
            comp.licenseRisk = this.classifyLicenseRisk(comp.license);
            return;
          }

          // Resolve from dictionary, cache, or registry
          const resolved = await this.resolveLicense(comp.name, comp.version, comp.ecosystem);
          if (resolved.license && resolved.license !== 'Unknown') {
            comp.license = resolved.license;
            comp.licenseRisk = resolved.licenseRisk;
          }
        })
      );
    }

    return results;
  }

  private static extractLicenseFromObject(obj: any): string {
    if (!obj) return '';
    if (typeof obj === 'string') return this.normalizeSpdx(obj);
    if (typeof obj === 'object') {
      if (obj.type && typeof obj.type === 'string') return this.normalizeSpdx(obj.type);
      if (obj.name && typeof obj.name === 'string') return this.normalizeSpdx(obj.name);
      if (Array.isArray(obj)) {
        return obj.map((item) => this.extractLicenseFromObject(item)).filter(Boolean).join(' OR ');
      }
    }
    return '';
  }

  private static normalizeSpdx(raw: string): string {
    const trimmed = raw.trim();
    const lower = trimmed.toLowerCase();
    if (lower === 'mit' || lower === 'mit license') return 'MIT';
    if (lower === 'apache-2.0' || lower === 'apache 2.0' || lower === 'apache version 2.0') return 'Apache-2.0';
    if (lower === 'bsd-3-clause' || lower === 'bsd 3-clause') return 'BSD-3-Clause';
    if (lower === 'bsd-2-clause' || lower === 'bsd 2-clause') return 'BSD-2-Clause';
    if (lower === 'isc') return 'ISC';
    if (lower === 'unlicense') return 'Unlicense';
    if (lower === 'cc0-1.0' || lower === 'cc0') return 'CC0-1.0';
    if (lower === 'mpl-2.0') return 'MPL-2.0';
    return trimmed;
  }
}


/**
 * Universal CWE (Common Weakness Enumeration) Resolver
 * Extracts or infers standardized CWE identifiers and descriptions
 * for SAST findings from rule metadata, description, or Semgrep/Opengrep patterns.
 */

export interface CweInfo {
  cweId: string;
  name: string;
  url: string;
}

const KNOWN_CWE_DICT: Record<string, string> = {
  'CWE-22': 'Path Traversal',
  'CWE-78': 'OS Command Injection',
  'CWE-79': 'Cross-Site Scripting (XSS)',
  'CWE-89': 'SQL Injection',
  'CWE-94': 'Improper Control of Generation of Code (Code Injection)',
  'CWE-134': 'Use of Externally-Controlled Format String',
  'CWE-200': 'Exposure of Sensitive Information to an Unauthorized Actor',
  'CWE-287': 'Improper Authentication',
  'CWE-319': 'Cleartext Transmission of Sensitive Information',
  'CWE-327': 'Use of a Broken or Risky Cryptographic Algorithm',
  'CWE-338': 'Use of Cryptographically Weak Pseudo-Random Number Generator',
  'CWE-352': 'Cross-Site Request Forgery (CSRF)',
  'CWE-384': 'Session Fixation',
  'CWE-400': 'Uncontrolled Resource Consumption (DoS)',
  'CWE-502': 'Deserialization of Untrusted Data',
  'CWE-601': 'URL Redirection to Untrusted Site (Open Redirect)',
  'CWE-611': 'Improper Restriction of XML External Entity Reference (XXE)',
  'CWE-613': 'Insufficient Session Expiration',
  'CWE-614': "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
  'CWE-639': 'Insecure Direct Object Reference (IDOR)',
  'CWE-798': 'Use of Hard-coded Credentials',
  'CWE-918': 'Server-Side Request Forgery (SSRF)',
  'CWE-942': 'Permissive Cross-Origin Resource Sharing (CORS)',
  'CWE-943': 'Improper Neutralization of Special Elements in Data Query (NoSQLi)',
  'CWE-1004': "Sensitive Cookie Without 'HttpOnly' Flag",
  'CWE-1021': 'Improper Restriction of Rendered UI Layers or Frames (Clickjacking)',
  'CWE-1321': 'Improper Globally Scoped Variable Modification (Prototype Pollution)',
  'CWE-1333': 'Inefficient Regular Expression Complexity (ReDoS)',
};

const RULE_KEYWORD_MAP: Array<{ regex: RegExp; cweId: string; name: string }> = [
  // Specific Opengrep rules & patterns
  { regex: /cookie-session-no-httponly|no-httponly|httponly/i, cweId: 'CWE-1004', name: "Sensitive Cookie Without 'HttpOnly' Flag" },
  { regex: /cookie-session-no-secure|no-secure/i, cweId: 'CWE-614', name: "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute" },
  { regex: /cookie-session-no-expires|no-expires/i, cweId: 'CWE-613', name: 'Insufficient Session Expiration' },
  { regex: /cookie-session-no-domain|cookie-session-no-path|cookie-session-default-name/i, cweId: 'CWE-16', name: 'Cookie Security Configuration Weakness' },
  { regex: /csurf|csrf|cross-site-request-forgery/i, cweId: 'CWE-352', name: 'Cross-Site Request Forgery (CSRF)' },
  { regex: /detected-generic-secret|hardcoded-secret|secret|password|api-key|private-key|token/i, cweId: 'CWE-798', name: 'Use of Hard-coded Credentials' },
  { regex: /sqli|sql-injection|sql_injection|node-postgres-sqli|mysql|psql/i, cweId: 'CWE-89', name: 'SQL Injection' },
  { regex: /unescaped-echo|reflected-xss|stored-xss|dangerouslysetinnerhtml|xss/i, cweId: 'CWE-79', name: 'Cross-Site Scripting (XSS)' },
  { regex: /command-injection|shell-injection|exec-injection|child_process\.exec|execFile/i, cweId: 'CWE-78', name: 'OS Command Injection' },
  { regex: /path-traversal|directory-traversal|filenametraversal|dot-dot/i, cweId: 'CWE-22', name: 'Path Traversal' },
  { regex: /deserialization|yaml\.load|pickle\.load|untrusted-deserialization/i, cweId: 'CWE-502', name: 'Deserialization of Untrusted Data' },
  { regex: /ssrf|server-side-request-forgery/i, cweId: 'CWE-918', name: 'Server-Side Request Forgery (SSRF)' },
  { regex: /open-redirect|unvalidated-redirect/i, cweId: 'CWE-601', name: 'URL Redirection to Untrusted Site' },
  { regex: /xxe|xml-external-entity|saxparser/i, cweId: 'CWE-611', name: 'XML External Entity (XXE)' },
  { regex: /prototype-pollution|object-assign|merge-recursive/i, cweId: 'CWE-1321', name: 'Prototype Pollution' },
  { regex: /eval|function-constructor|code-injection/i, cweId: 'CWE-94', name: 'Code Injection' },
  { regex: /jwt-none|jwt-decode|broken-auth|missing-auth/i, cweId: 'CWE-287', name: 'Improper Authentication' },
  { regex: /idor|broken-access-control|bfla|bola/i, cweId: 'CWE-639', name: 'Insecure Direct Object Reference (IDOR)' },
  { regex: /insecure-transport|cleartext|no-ssl|no-tls/i, cweId: 'CWE-319', name: 'Cleartext Transmission of Sensitive Data' },
  { regex: /weak-crypto|md5|sha1|des|rc4/i, cweId: 'CWE-327', name: 'Use of a Broken Cryptographic Algorithm' },
  { regex: /weak-random|math\.random/i, cweId: 'CWE-338', name: 'Cryptographically Weak PRNG' },
  { regex: /cors|wildcard-origin/i, cweId: 'CWE-942', name: 'Permissive CORS Policy' },
  { regex: /redos|regex-dos|evil-regex/i, cweId: 'CWE-1333', name: 'Regular Expression Denial of Service (ReDoS)' },
  { regex: /nosqli|nosql-injection/i, cweId: 'CWE-943', name: 'NoSQL Injection' },
  { regex: /format-string/i, cweId: 'CWE-134', name: 'Format String Vulnerability' },
  { regex: /clickjacking|frame-ancestors|x-frame-options/i, cweId: 'CWE-1021', name: 'Clickjacking' },
];

export function resolveFindingCwe(finding: {
  toolId?: string | null;
  ruleId: string;
  ruleName?: string | null;
  title?: string;
  description?: string | null;
  cveId?: string | null;
  rawSarif?: any;
}): CweInfo {
  // 1. Direct CWE in cveId
  if (finding.cveId && /^cwe-\d+/i.test(finding.cveId.trim())) {
    const cleanId = finding.cveId.trim().toUpperCase();
    const name = KNOWN_CWE_DICT[cleanId] || 'Software Weakness';
    const cweNum = cleanId.replace(/\D/g, '');
    return {
      cweId: cleanId,
      name,
      url: `https://cwe.mitre.org/data/definitions/${cweNum}.html`,
    };
  }

  // 2. Direct CWE in rawSarif properties / tags / rule
  const rawProps = finding.rawSarif?.properties || {};
  const ruleProps = finding.rawSarif?.rule?.properties || finding.rawSarif?.ruleProperties || {};
  const cweProp = rawProps.cwe || ruleProps.cwe;
  if (cweProp) {
    const rawVal = Array.isArray(cweProp) ? cweProp[0] : String(cweProp);
    const match = String(rawVal).match(/cwe-\d+/i);
    if (match) {
      const cleanId = match[0].toUpperCase();
      const name = KNOWN_CWE_DICT[cleanId] || String(rawVal).split(':')[1]?.trim() || 'Software Weakness';
      const cweNum = cleanId.replace(/\D/g, '');
      return {
        cweId: cleanId,
        name,
        url: `https://cwe.mitre.org/data/definitions/${cweNum}.html`,
      };
    }
  }

  // 3. Check tags array in properties
  const tags = rawProps.tags || ruleProps.tags;
  if (Array.isArray(tags)) {
    for (const tag of tags) {
      const match = String(tag).match(/cwe-\d+/i);
      if (match) {
        const cleanId = match[0].toUpperCase();
        const name = KNOWN_CWE_DICT[cleanId] || 'Software Weakness';
        const cweNum = cleanId.replace(/\D/g, '');
        return {
          cweId: cleanId,
          name,
          url: `https://cwe.mitre.org/data/definitions/${cweNum}.html`,
        };
      }
    }
  }

  // 4. Regex search in ruleId, ruleName, title, description
  const searchText = `${finding.ruleId} ${finding.ruleName || ''} ${finding.title || ''} ${finding.description || ''}`;
  const directMatch = searchText.match(/cwe-?\d+/i);
  if (directMatch) {
    const cleanId = directMatch[0].replace('-', '').replace(/cwe/i, 'CWE-');
    const name = KNOWN_CWE_DICT[cleanId] || 'Software Weakness';
    const cweNum = cleanId.replace(/\D/g, '');
    return {
      cweId: cleanId,
      name,
      url: `https://cwe.mitre.org/data/definitions/${cweNum}.html`,
    };
  }

  // 5. Intelligent pattern dictionary for Semgrep/Opengrep rule signatures
  for (const mapping of RULE_KEYWORD_MAP) {
    if (mapping.regex.test(searchText)) {
      const cweNum = mapping.cweId.replace(/\D/g, '');
      return {
        cweId: mapping.cweId,
        name: mapping.name,
        url: `https://cwe.mitre.org/data/definitions/${cweNum}.html`,
      };
    }
  }

  // 6. Generic SAST Fallback
  return {
    cweId: 'CWE-699',
    name: 'Software Development Weakness',
    url: 'https://cwe.mitre.org/data/definitions/699.html',
  };
}


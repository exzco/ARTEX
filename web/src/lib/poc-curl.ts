export interface PocStepInput {
  action: string;
  result?: string;
}

export interface PocCurlContext {
  preconditions?: string[];
  assetUrls?: string[];
  trafficMethod?: string;
  trafficUrl?: string;
  trafficReqHead?: string;
  trafficReqBody?: string;
}

export interface PocCurlStep {
  index: number;
  curl: string;
  converted: boolean;
  sourceAction: string;
  result?: string;
  note?: string;
}

export function shellQuote(value: string): string {
  if (/[\r\n]/.test(value)) {
    return `$'${value
      .replaceAll("\\", "\\\\")
      .replaceAll("'", "\\'")
      .replaceAll("\r", "\\r")
      .replaceAll("\n", "\\n")}'`;
  }
  return `'${value.replaceAll("'", "'\\''")}'`;
}

function hasPlaceholder(value: string): boolean {
  return /<[a-zA-Z0-9_\s./-]+>/.test(value);
}

function normalizeCookieHeader(raw: string): string {
  // Handle "PHPSESSID=abc, security=low" -> "PHPSESSID=abc; security=low"
  return raw
    .trim()
    .replace(/,\s*(?=[a-zA-Z0-9_.-]+=)/g, "; ")
    .replace(/\s*;\s*/g, "; ");
}

function parseRawHeaders(reqHead?: string): {
  cookie?: string;
  headers: Array<{ name: string; value: string }>;
} {
  if (!reqHead) return { headers: [] };
  const skip = new Set([
    "host",
    "content-length",
    "connection",
    "proxy-connection",
    "accept-encoding",
    "accept-language",
    "user-agent",
    "accept",
  ]);
  let cookie: string | undefined;
  const headers: Array<{ name: string; value: string }> = [];
  for (const line of reqHead.replaceAll("\r\n", "\n").split("\n")) {
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const name = line.slice(0, colon).trim();
    const value = line.slice(colon + 1).trim();
    if (!name || !value) continue;
    const lower = name.toLowerCase();
    if (lower === "cookie") {
      cookie = cookie ? `${cookie}; ${value}` : value;
      continue;
    }
    if (skip.has(lower)) continue;
    headers.push({ name, value });
  }
  return { cookie, headers };
}

function mergeCookies(pocCookie?: string, realCookie?: string): string | undefined {
  const normPoc = pocCookie ? normalizeCookieHeader(pocCookie) : undefined;
  const normReal = realCookie ? normalizeCookieHeader(realCookie) : undefined;
  if (!normPoc) return normReal;
  if (!normReal) return normPoc;
  if (hasPlaceholder(normPoc)) {
    // Prefer real captured session cookie when PoC uses placeholders like <valid> or <admin session>.
    return normReal;
  }
  return normPoc;
}

function extractPreconditionContext(preconditions?: string[]): {
  cookie?: string;
  headers: Array<{ name: string; value: string }>;
} {
  let cookie: string | undefined;
  const headers: Array<{ name: string; value: string }> = [];
  for (const raw of preconditions ?? []) {
    const trimmed = raw.trim();
    const cookieMatch = /^Cookie:\s*(.+)$/i.exec(trimmed);
    if (cookieMatch) {
      cookie = normalizeCookieHeader(cookieMatch[1]);
      continue;
    }
    const authMatch = /^(Authorization|X-[A-Za-z0-9-]+):\s*(.+)$/i.exec(trimmed);
    if (authMatch) {
      headers.push({ name: authMatch[1], value: authMatch[2].trim() });
    }
  }
  return { cookie, headers };
}

function stripQuery(rawUrl: string): string {
  const q = rawUrl.indexOf("?");
  return q >= 0 ? rawUrl.slice(0, q) : rawUrl;
}

function pickOriginAndDefaultEndpoint(
  assetUrls: string[] | undefined,
  trafficUrl: string | undefined,
): { origin?: string; defaultEndpoint?: string } {
  const candidates: string[] = [];
  if (trafficUrl) candidates.push(trafficUrl.trim());
  for (const a of assetUrls ?? []) {
    const clean = a.trim().replace(/^(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+/i, "");
    if (clean) candidates.push(clean);
  }
  let origin: string | undefined;
  let defaultEndpoint: string | undefined;
  for (const raw of candidates) {
    try {
      const u = new URL(raw);
      if (!origin) origin = u.origin;
      if (!defaultEndpoint && u.pathname && u.pathname !== "/") {
        defaultEndpoint = `${u.origin}${u.pathname}`;
      }
    } catch {
      // Ignore host-only strings here
    }
  }
  return { origin, defaultEndpoint };
}

function splitFormParamsRespectingQuotes(raw: string): string[] {
  const parts: string[] = [];
  let start = 0;
  let quote: "'" | '"' | null = null;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if ((ch === "'" || ch === '"') && raw[i - 1] !== "\\") {
      if (quote === ch) quote = null;
      else if (quote === null) quote = ch;
    } else if (ch === "&" && quote === null) {
      const rest = raw.slice(i + 1);
      if (/^[a-zA-Z_][a-zA-Z0-9_.-]{0,31}=/.test(rest)) {
        const piece = raw.slice(start, i);
        if (piece) parts.push(piece);
        start = i + 1;
      }
    }
  }
  const tail = raw.slice(start);
  if (tail) parts.push(tail);
  return parts;
}

function hasPercentEncoding(s: string): boolean {
  return /%[0-9a-fA-F]{2}/.test(s);
}

function needsUrlEncoding(s: string): boolean {
  return /[\s'"<>()\\]/.test(s);
}

function formatUrlAndQueryFlags(
  method: string,
  fullUrl: string,
): { useGetFlag: boolean; urlArg: string; queryFlags: string[] } {
  const qIdx = fullUrl.indexOf("?");
  if (qIdx < 0) {
    return { useGetFlag: false, urlArg: fullUrl, queryFlags: [] };
  }
  const baseUrl = fullUrl.slice(0, qIdx);
  const rawQuery = fullUrl.slice(qIdx + 1);
  if (!rawQuery) {
    return { useGetFlag: false, urlArg: baseUrl, queryFlags: [] };
  }
  // Keep already percent-encoded URLs intact (only escape raw spaces if mixed) so %27/%3B won't be double-encoded.
  if (hasPercentEncoding(rawQuery)) {
    const normalized = rawQuery.replaceAll(" ", "%20");
    return { useGetFlag: false, urlArg: `${baseUrl}?${normalized}`, queryFlags: [] };
  }
  if (!needsUrlEncoding(rawQuery)) {
    return { useGetFlag: false, urlArg: fullUrl, queryFlags: [] };
  }
  const params = splitFormParamsRespectingQuotes(rawQuery);
  const flags = params.map((p) => `--data-urlencode ${shellQuote(p)}`);
  return {
    useGetFlag: method === "GET",
    urlArg: baseUrl,
    queryFlags: flags,
  };
}

function assembleCurlCommand(opts: {
  method: string;
  url: string;
  cookie?: string;
  headers?: Array<{ name: string; value: string }>;
  body?: string;
  formFields?: string[];
  stdinPayload?: string;
}): string {
  const parts: string[] = ["curl -i"];
  const { useGetFlag, urlArg, queryFlags } = formatUrlAndQueryFlags(opts.method, opts.url);

  if (useGetFlag || (!opts.body && !opts.formFields?.length && queryFlags.length > 0 && opts.method === "GET")) {
    parts.push("-G");
  } else if (opts.method && opts.method !== "GET") {
    parts.push(`-X ${opts.method}`);
  } else if ((opts.body || opts.formFields?.length) && opts.method === "GET") {
    parts.push("-G");
  }

  parts.push(shellQuote(urlArg));

  if (opts.cookie) {
    parts.push(`-b ${shellQuote(opts.cookie)}`);
  }

  const seenHeaderNames = new Set<string>();
  for (const h of opts.headers ?? []) {
    const key = h.name.toLowerCase();
    if (key === "cookie" || seenHeaderNames.has(key)) continue;
    seenHeaderNames.add(key);
    parts.push(`-H ${shellQuote(`${h.name}: ${h.value}`)}`);
  }

  if (queryFlags.length > 0) {
    parts.push(...queryFlags);
  }

  if (opts.formFields && opts.formFields.length > 0) {
    for (const f of opts.formFields) {
      parts.push(`-F ${shellQuote(f)}`);
    }
  } else if (opts.body !== undefined && opts.body !== "") {
    const trimmedBody = opts.body.trim();
    const hasContentType = seenHeaderNames.has("content-type");
    if (!hasContentType && (trimmedBody.startsWith("{") || trimmedBody.startsWith("["))) {
      parts.push(`-H ${shellQuote("Content-Type: application/json")}`);
    }
    if (opts.method === "GET") {
      for (const param of splitFormParamsRespectingQuotes(opts.body)) {
        if (hasPercentEncoding(param)) {
          parts.push(`--data-raw ${shellQuote(param)}`);
        } else {
          parts.push(`--data-urlencode ${shellQuote(param)}`);
        }
      }
    } else {
      parts.push(`--data-raw ${shellQuote(opts.body)}`);
    }
  }

  const cmd = parts.join(" ");
  return opts.stdinPayload ? `${cmd} <<< ${shellQuote(opts.stdinPayload)}` : cmd;
}

function parseInlineHttpStep(rawAction: string): {
  method: string;
  rawTarget: string;
  cookie?: string;
  headers: Array<{ name: string; value: string }>;
  body?: string;
  formFields?: string[];
  stdinPayload?: string;
  detectedParam?: string;
} | null {
  const normalized = rawAction.replaceAll("\r\n", "\n");
  const lines = normalized.split("\n");
  const httpLineIdx = lines.findIndex((l) => /^\s*(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+\S+/i.test(l));
  if (httpLineIdx < 0) return null;

  const line = lines[httpLineIdx].trim();
  const methodMatch = /^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(.+)$/i.exec(line);
  if (!methodMatch) return null;

  const method = methodMatch[1].toUpperCase();
  let rest = methodMatch[2].trim();

  // Extract inline "(Cookie: ...)" modifier if present
  let inlineCookie: string | undefined;
  rest = rest.replace(/\(\s*Cookie:\s*([^)]+)\)/i, (_, val: string) => {
    inlineCookie = normalizeCookieHeader(val);
    return " ";
  });

  let rawTarget = rest;
  let body: string | undefined;
  let formFields: string[] | undefined;
  let stdinPayload: string | undefined;
  const headers: Array<{ name: string; value: string }> = [];

  // Multipart upload syntax: "multipart uploaded=@file.php (<?php ... ?>)"
  const multiIdx = rest.search(/\s+multipart\b/i);
  if (multiIdx > 0) {
    rawTarget = rest.slice(0, multiIdx).trim();
    const multiPart = rest.slice(multiIdx).replace(/^\s*multipart\s*/i, "").trim();
    const fileMatch = /^([a-zA-Z_][a-zA-Z0-9_.-]*)=@([^\s(]+)(?:\s*\(([\s\S]+)\))?/.exec(multiPart);
    if (fileMatch) {
      const fieldName = fileMatch[1];
      const filename = fileMatch[2];
      const fileContent = fileMatch[3]?.trim();
      if (fileContent && (fileContent.includes("<?") || fileContent.includes("<") || fileContent.length >= 4)) {
        const mimeSuffix = filename.toLowerCase().endsWith(".php") ? ";type=application/x-php" : "";
        formFields = [`${fieldName}=@-;filename=${filename}${mimeSuffix}`];
        stdinPayload = fileContent;
      } else {
        formFields = [`${fieldName}=@${filename}`];
      }
    }
  } else {
    // Check "body: ..." or "-d ..." or inline JSON payload
    const bodyIdx = rest.search(/\s+(?:body:|data:|--data(?:-raw)?\s+)/i);
    if (bodyIdx > 0) {
      rawTarget = rest.slice(0, bodyIdx).trim();
      body = rest
        .slice(bodyIdx)
        .replace(/^\s+(?:body:|data:|--data(?:-raw)?\s+)/i, "")
        .trim();
    } else {
      const jsonIdx = rest.search(/\s+\{[\s\S]*\}$/);
      if (jsonIdx > 0) {
        rawTarget = rest.slice(0, jsonIdx).trim();
        body = rest.slice(jsonIdx).trim();
      } else {
        // Strip trailing descriptive clauses like "HTTP/1.1 ..." or Chinese annotations
        rawTarget = rest
          .replace(/\s+HTTP\/[12](?:\.[01])?.*$/i, "")
          .replace(/\s+[（(][^)]*[）)]\s*$/, "")
          .trim();
      }
    }
  }

  // Also check subsequent non-HTTP lines for "body: ..." or JSON payload
  for (let i = httpLineIdx + 1; i < lines.length; i++) {
    const sub = lines[i].trim();
    if (!sub) continue;
    const bodyLine = /^(?:body|payload)[:：]\s*(.+)$/i.exec(sub);
    if (bodyLine && !body && !formFields) {
      if (sub.toLowerCase().startsWith("body:")) {
        body = bodyLine[1].trim();
      }
      continue;
    }
    const headerLine = /^(Cookie|Authorization|Content-Type|X-[A-Za-z0-9-]+):\s*(.+)$/i.exec(sub);
    if (headerLine) {
      if (headerLine[1].toLowerCase() === "cookie") {
        inlineCookie = normalizeCookieHeader(headerLine[2]);
      } else {
        headers.push({ name: headerLine[1], value: headerLine[2].trim() });
      }
    }
  }

  // Record first param name for follow-up shorthand primitives like "id=1' AND SLEEP(3)-- -"
  let detectedParam: string | undefined;
  const qIdx = rawTarget.indexOf("?");
  if (qIdx >= 0) {
    const pm = /^([a-zA-Z_][a-zA-Z0-9_.-]{0,31})=/.exec(rawTarget.slice(qIdx + 1));
    if (pm) detectedParam = pm[1];
  } else if (body) {
    const pm = /^([a-zA-Z_][a-zA-Z0-9_.-]{0,31})=/.exec(body);
    if (pm) detectedParam = pm[1];
  }

  return { method, rawTarget, cookie: inlineCookie, headers, body, formFields, stdinPayload, detectedParam };
}

function resolveTargetUrl(rawTarget: string, origin?: string, lastEndpointBase?: string): string | null {
  if (/^https?:\/\//i.test(rawTarget)) {
    return rawTarget;
  }
  if (rawTarget.startsWith(".../")) {
    if (!lastEndpointBase) return null;
    const base = stripQuery(lastEndpointBase).replace(/\/$/, "");
    const suffix = rawTarget.slice(3); // keeps "/?..." or "/..."
    if (suffix.startsWith("/?")) {
      return `${stripQuery(lastEndpointBase)}${suffix.slice(1)}`;
    }
    return `${base}${suffix}`;
  }
  if (rawTarget.startsWith("/")) {
    if (!origin) return null;
    return `${origin.replace(/\/$/, "")}${rawTarget}`;
  }
  return null;
}

export function convertStepsToCurl(steps: PocStepInput[], ctx: PocCurlContext): PocCurlStep[] {
  const pre = extractPreconditionContext(ctx.preconditions);
  const pktHeaders = parseRawHeaders(ctx.trafficReqHead);
  const effectiveDefaultCookie = mergeCookies(pre.cookie, pktHeaders.cookie);
  const defaultHeaders = [...pktHeaders.headers, ...pre.headers];

  const { origin, defaultEndpoint } = pickOriginAndDefaultEndpoint(ctx.assetUrls, ctx.trafficUrl);
  let lastEndpointBase = defaultEndpoint;
  let lastMethod = (ctx.trafficMethod || "GET").toUpperCase();
  let lastParam: string | undefined;

  if (ctx.trafficUrl) {
    try {
      const u = new URL(ctx.trafficUrl);
      const firstKey = u.searchParams.keys().next().value;
      if (firstKey) lastParam = firstKey;
    } catch {
      // ignore
    }
  }

  return steps.map((st, index) => {
    const action = st.action.trim();
    if (/^(?:\$\s*)?curl\s+/i.test(action)) {
      return {
        index,
        curl: action
          .replace(/^\$\s*/, "")
          .replace(/\\\r?\n\s*/g, " ")
          .replace(/[\r\n]+/g, " ")
          .trim(),
        converted: true,
        sourceAction: st.action,
        result: st.result,
      };
    }

    // 1. Explicit HTTP line inside step action
    const httpParsed = parseInlineHttpStep(action);
    if (httpParsed) {
      const resolvedUrl = resolveTargetUrl(httpParsed.rawTarget, origin, lastEndpointBase);
      if (resolvedUrl) {
        lastEndpointBase = stripQuery(resolvedUrl);
        lastMethod = httpParsed.method;
        if (httpParsed.detectedParam) lastParam = httpParsed.detectedParam;
        const stepCookie = mergeCookies(httpParsed.cookie ?? pre.cookie, pktHeaders.cookie);
        const curl = assembleCurlCommand({
          method: httpParsed.method,
          url: resolvedUrl,
          cookie: stepCookie,
          headers: [...defaultHeaders, ...httpParsed.headers],
          body: httpParsed.body,
          formFields: httpParsed.formFields,
          stdinPayload: httpParsed.stdinPayload,
        });
        return {
          index,
          curl,
          converted: true,
          sourceAction: st.action,
          result: st.result,
        };
      }
    }

    // 2. Shorthand parameter payload primitive: e.g. "id=1' AND SLEEP(3)-- -"
    const paramMatch = /^([a-zA-Z_][a-zA-Z0-9_.-]{0,31})=(.+)$/.exec(action);
    if (paramMatch && lastEndpointBase) {
      lastParam = paramMatch[1];
      const methodForParam = lastMethod === "POST" || lastMethod === "PUT" || lastMethod === "PATCH" ? lastMethod : "GET";
      const targetUrl = methodForParam === "GET" ? `${lastEndpointBase}?${action}` : lastEndpointBase;
      const curl = assembleCurlCommand({
        method: methodForParam,
        url: targetUrl,
        cookie: effectiveDefaultCookie,
        headers: defaultHeaders,
        body: methodForParam === "GET" ? undefined : action,
      });
      return {
        index,
        curl,
        converted: true,
        sourceAction: st.action,
        result: st.result,
      };
    }

    // 3. SQL UNION shorthand fragment: e.g. "UNION database(),current_user()"
    if (/^UNION\s+/i.test(action) && lastEndpointBase && lastParam) {
      const expr = action.replace(/^UNION\s+(?:SELECT\s+)?/i, "").trim();
      const payload = `${lastParam}=1' UNION SELECT ${expr}-- -`;
      const methodForUnion = lastMethod === "POST" ? "POST" : "GET";
      const curl = assembleCurlCommand({
        method: methodForUnion,
        url: methodForUnion === "GET" ? `${lastEndpointBase}?${payload}` : lastEndpointBase,
        cookie: effectiveDefaultCookie,
        headers: defaultHeaders,
        body: methodForUnion === "GET" ? undefined : payload,
      });
      return {
        index,
        curl,
        converted: true,
        sourceAction: st.action,
        result: st.result,
        note: "基于上下文端点与参数构造的可复现 cURL",
      };
    }

    // 4. Fallback: preserve original primitive cleanly when no URL/endpoint exists
    return {
      index,
      curl: action,
      converted: false,
      sourceAction: st.action,
      result: st.result,
    };
  });
}

export function buildCurlFromPacket(opts: {
  method: string;
  url: string;
  reqHead?: string;
  reqBody?: string;
  binary?: boolean;
}): string {
  const method = (opts.method || "GET").toUpperCase();
  const { cookie, headers } = parseRawHeaders(opts.reqHead);
  let body = opts.reqBody;
  if (opts.binary) {
    body = undefined;
  }
  return assembleCurlCommand({
    method,
    url: opts.url,
    cookie,
    headers,
    body,
  });
}

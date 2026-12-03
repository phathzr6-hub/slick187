const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const { groups } = require("./src/members");

const publicDirectory = path.join(__dirname, "public");
const port = Number(process.env.PORT) || 3000;
const requestWindowMs = 60_000;
const requestLimits = {
  api: 60,
  static: 240,
};
const maxRateLimitEntries = 8192;
const requestCounts = new Map();
const mimeTypes = {
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".png": "image/png",
  ".svg": "image/svg+xml",
};

function setSecurityHeaders(response) {
  response.setHeader("X-Content-Type-Options", "nosniff");
  response.setHeader("X-Frame-Options", "DENY");
  response.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  response.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  response.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; "
      +       "form-action 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; "
      + "font-src 'self' https://fonts.gstatic.com data:; img-src 'self' https: data:; "
      + "connect-src 'self'; frame-src https://www.youtube-nocookie.com",
  );
}

function isWithinRateLimit(key, limit, now) {
  let bucket = requestCounts.get(key);
  if (!bucket || now - bucket.startedAt >= requestWindowMs) {
    if (requestCounts.size >= maxRateLimitEntries) {
      for (const [entryKey, entry] of requestCounts) {
        if (now - entry.startedAt >= requestWindowMs) requestCounts.delete(entryKey);
      }
    }

    if (!requestCounts.has(key) && requestCounts.size >= maxRateLimitEntries) {
      return { allowed: false, retryAfter: 1 };
    }

    bucket = { startedAt: now, count: 0 };
    requestCounts.set(key, bucket);
  }

  bucket.count += 1;
  return {
    allowed: bucket.count <= limit,
    retryAfter: Math.max(1, Math.ceil((bucket.startedAt + requestWindowMs - now) / 1000)),
  };
}

function limitRequest(request, response, pathname) {
  const remoteAddress = request.socket.remoteAddress || "unknown";
  const kind = pathname === "/api/members" ? "api" : "static";
  const result = isWithinRateLimit(`${kind}:${remoteAddress}`, requestLimits[kind], Date.now());
  if (result.allowed) return false;

  response.setHeader("Retry-After", String(result.retryAfter));
  sendJson(response, 429, { error: "Too many requests. Please retry later." });
  return true;
}

function sendJson(response, statusCode, data) {
  response.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  response.end(JSON.stringify(data));
}

function serveFile(request, response, pathname) {
  const requestedPath = pathname === "/" ? "/index.html" : pathname;
  let decodedPath;

  try {
    decodedPath = decodeURIComponent(requestedPath);
  } catch {
    sendJson(response, 400, { error: "Invalid URL path" });
    return;
  }

  const filePath = path.resolve(publicDirectory, `.${decodedPath}`);
  if (!filePath.startsWith(`${publicDirectory}${path.sep}`) && filePath !== path.join(publicDirectory, "index.html")) {
    sendJson(response, 403, { error: "Forbidden" });
    return;
  }

  fs.readFile(filePath, (error, contents) => {
    if (error) {
      if (error.code === "ENOENT" || error.code === "EISDIR") {
        sendJson(response, 404, { error: "Not found" });
        return;
      }

      console.error("Failed to read requested file:", error);
      sendJson(response, 500, { error: "Unable to serve requested file" });
      return;
    }

    response.writeHead(200, {
      "Content-Type": mimeTypes[path.extname(filePath)] || "application/octet-stream",
      "Cache-Control": "no-cache",
    });
    if (request.method === "HEAD") {
      response.end();
      return;
    }
    response.end(contents);
  });
}

const server = http.createServer({ maxHeaderSize: 16 * 1024 }, (request, response) => {
  setSecurityHeaders(response);

  const requestUrl = request.url;
  if (typeof requestUrl !== "string" || requestUrl.length > 2048
    || !requestUrl.startsWith("/") || requestUrl.startsWith("//")) {
    sendJson(response, 400, { error: "Invalid request URL" });
    return;
  }

  let pathname;
  try {
    pathname = new URL(requestUrl, "http://localhost").pathname;
  } catch {
    sendJson(response, 400, { error: "Invalid request URL" });
    return;
  }

  if (limitRequest(request, response, pathname)) return;

  if (request.method !== "GET" && request.method !== "HEAD") {
    response.setHeader("Allow", "GET, HEAD");
    sendJson(response, 405, { error: "Method not allowed" });
    return;
  }

  if (request.headers["transfer-encoding"] || Number(request.headers["content-length"] || 0) > 0) {
    response.setHeader("Connection", "close");
    response.writeHead(400, { "Content-Type": "application/json; charset=utf-8" });
    response.end(JSON.stringify({ error: "Request bodies are not supported" }), () => request.destroy());
    return;
  }

  if (pathname === "/api/members") {
    sendJson(response, 200, {
      total: groups.reduce((count, group) => count + group.members.length, 0),
      groups,
    });
    return;
  }

  if (pathname.startsWith("/api/")) {
    sendJson(response, 404, { error: "Not found" });
    return;
  }

  serveFile(request, response, pathname);
});

server.headersTimeout = 10_000;
server.requestTimeout = 15_000;
server.keepAliveTimeout = 5_000;

server.listen(port, () => {
  console.log(`Slick 187 server running at http://localhost:${port}`);
});

server.on("error", (error) => {
  console.error("Failed to start Slick 187 server:", error);
  process.exitCode = 1;
});

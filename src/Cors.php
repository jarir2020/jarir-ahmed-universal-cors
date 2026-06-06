<?php

namespace JarirAhmed\UniversalCors;

/**
 * Framework-agnostic CORS handler.
 *
 * Secure by default: nothing is allowed unless you configure it, the wildcard
 * origin can never be combined with credentials, and the matching origin is
 * reflected (never a blanket "*") whenever credentials are enabled.
 *
 * Typical usage (plain PHP, at the very top of your front controller / API):
 *
 *   use JarirAhmed\UniversalCors\Cors;
 *
 *   $cors = new Cors([
 *       'allowOrigins'     => ['https://app.example.com', 'http://localhost:3000'],
 *       'allowMethods'     => ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
 *       'allowHeaders'     => ['Content-Type', 'Authorization'],
 *       'allowCredentials' => true,
 *       'maxAge'           => 3600,
 *   ]);
 *
 *   if ($cors->send()) {
 *       exit; // preflight handled — stop here
 *   }
 */
class Cors
{
    /** @var string[] Exact origins, or ['*'] to allow any (credentials must be off). */
    private array $allowOrigins;
    /** @var string[] Wildcard patterns, e.g. "https://*.example.com". */
    private array $allowOriginPatterns;
    /** @var string[] */
    private array $allowMethods;
    /** @var string[] */
    private array $allowHeaders;
    /** @var string[] */
    private array $exposeHeaders;
    private bool $allowCredentials;
    private int $maxAge;

    /**
     * @param array $config Keys: allowOrigins, allowOriginPatterns, allowMethods,
     *                      allowHeaders, exposeHeaders, allowCredentials, maxAge.
     * @throws \InvalidArgumentException for the forbidden "*" + credentials combination.
     */
    public function __construct(array $config = [])
    {
        $this->allowOrigins = array_values((array) ($config['allowOrigins'] ?? []));
        $this->allowOriginPatterns = array_values((array) ($config['allowOriginPatterns'] ?? []));
        $this->allowMethods = array_values((array) ($config['allowMethods'] ?? ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']));
        $this->allowHeaders = array_values((array) ($config['allowHeaders'] ?? ['Content-Type', 'Authorization']));
        $this->exposeHeaders = array_values((array) ($config['exposeHeaders'] ?? []));
        $this->allowCredentials = (bool) ($config['allowCredentials'] ?? false);
        $this->maxAge = (int) ($config['maxAge'] ?? 0);

        if ($this->allowCredentials && in_array('*', $this->allowOrigins, true)) {
            throw new \InvalidArgumentException(
                'Access-Control-Allow-Credentials cannot be combined with a wildcard origin ("*"). '
                . 'List explicit origins instead.'
            );
        }
    }

    /**
     * Compute the CORS response headers for a given request, without touching global
     * state. Pure and unit-testable.
     *
     * @param string      $origin         The request Origin header value.
     * @param string      $method         The request method (e.g. GET, OPTIONS).
     * @param string|null $requestHeaders The Access-Control-Request-Headers value (preflight).
     * @return CorsResult
     */
    public function resolve(string $origin, string $method, ?string $requestHeaders = null): CorsResult
    {
        $method = strtoupper($method);
        $isPreflight = ($method === 'OPTIONS');
        $headers = [];

        $allowOrigin = $this->resolveAllowOrigin($origin);

        // No Origin, or an origin that isn't allowed: emit no CORS-allow headers.
        // (For a preflight we still answer 204 so the browser gets a clean response.)
        if ($allowOrigin === null) {
            return new CorsResult($headers, $isPreflight, $isPreflight ? 204 : null);
        }

        $headers['Access-Control-Allow-Origin'] = $allowOrigin;
        if ($allowOrigin !== '*') {
            // Response depends on the request Origin, so caches must vary on it.
            $headers['Vary'] = 'Origin';
        }
        if ($this->allowCredentials) {
            $headers['Access-Control-Allow-Credentials'] = 'true';
        }
        if ($this->exposeHeaders) {
            $headers['Access-Control-Expose-Headers'] = implode(', ', $this->exposeHeaders);
        }

        if ($isPreflight) {
            $headers['Access-Control-Allow-Methods'] = implode(', ', $this->allowMethods);
            // Reflect requested headers when configured to, else advertise the allowlist.
            $headers['Access-Control-Allow-Headers'] = $this->allowHeaders === ['*'] && $requestHeaders
                ? $requestHeaders
                : implode(', ', $this->allowHeaders);
            if ($this->maxAge > 0) {
                $headers['Access-Control-Max-Age'] = (string) $this->maxAge;
            }
            return new CorsResult($headers, true, 204);
        }

        return new CorsResult($headers, false, null);
    }

    /**
     * Read the current request from $server (defaults to $_SERVER) and resolve.
     */
    public function handle(?array $server = null): CorsResult
    {
        $server = $server ?? $_SERVER;
        $origin = $server['HTTP_ORIGIN'] ?? '';
        $method = $server['REQUEST_METHOD'] ?? 'GET';
        $requestHeaders = $server['HTTP_ACCESS_CONTROL_REQUEST_HEADERS'] ?? null;

        return $this->resolve($origin, $method, $requestHeaders);
    }

    /**
     * Resolve and emit the headers for the current request.
     *
     * @return bool True if this was a preflight request that has been fully answered —
     *              the caller should stop processing (e.g. `exit`).
     */
    public function send(?array $server = null): bool
    {
        $result = $this->handle($server);

        if (!headers_sent()) {
            foreach ($result->headers as $name => $value) {
                header($name . ': ' . $value, true);
            }
            if ($result->status !== null) {
                http_response_code($result->status);
            }
        }

        return $result->isPreflight;
    }

    /**
     * @return string|null The value for Access-Control-Allow-Origin, or null when the
     *                     origin is not permitted.
     */
    private function resolveAllowOrigin(string $origin): ?string
    {
        // Anonymous wildcard is only safe without credentials.
        if (!$this->allowCredentials && in_array('*', $this->allowOrigins, true)) {
            return '*';
        }
        if ($origin === '') {
            return null;
        }
        foreach ($this->allowOrigins as $allowed) {
            if ($allowed !== '*' && strcasecmp($allowed, $origin) === 0) {
                return $origin; // reflect the exact origin
            }
        }
        foreach ($this->allowOriginPatterns as $pattern) {
            if (preg_match(self::patternToRegex($pattern), $origin)) {
                return $origin;
            }
        }
        // Wildcard listed but credentials are on: reflect only exact/pattern matches above.
        return null;
    }

    /** Convert a wildcard origin pattern (e.g. "https://*.example.com") to a regex. */
    private static function patternToRegex(string $pattern): string
    {
        // Escape everything, then turn the escaped "*" back into a "one or more
        // host-safe characters" matcher (so *.example.com does not match evil.com).
        $quoted = preg_quote($pattern, '#');
        $regex = str_replace('\*', '[A-Za-z0-9-]+', $quoted);
        return '#^' . $regex . '$#i';
    }
}

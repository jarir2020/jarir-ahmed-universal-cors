<?php

namespace JarirAhmed\UniversalCors;

/**
 * The outcome of resolving CORS for a request: the response headers to send,
 * whether the request was a preflight, and an optional status code (204 for
 * a preflight that should short-circuit).
 */
class CorsResult
{
    /** @var array<string,string> Header name => value. */
    public array $headers;
    public bool $isPreflight;
    /** @var int|null Status code to set, or null to leave the response status untouched. */
    public ?int $status;

    /**
     * @param array<string,string> $headers
     */
    public function __construct(array $headers, bool $isPreflight, ?int $status)
    {
        $this->headers = $headers;
        $this->isPreflight = $isPreflight;
        $this->status = $status;
    }

    /** Whether any Access-Control-Allow-Origin header was produced. */
    public function isAllowed(): bool
    {
        return isset($this->headers['Access-Control-Allow-Origin']);
    }
}

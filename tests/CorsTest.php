<?php

namespace JarirAhmed\UniversalCors\Tests;

use JarirAhmed\UniversalCors\Cors;
use PHPUnit\Framework\TestCase;

class CorsTest extends TestCase
{
    public function testDeniedByDefault()
    {
        $cors = new Cors();
        $result = $cors->resolve('https://app.example.com', 'GET');
        $this->assertFalse($result->isAllowed());
        $this->assertArrayNotHasKey('Access-Control-Allow-Origin', $result->headers);
    }

    public function testExactOriginIsReflectedWithVary()
    {
        $cors = new Cors(['allowOrigins' => ['https://app.example.com']]);
        $result = $cors->resolve('https://app.example.com', 'GET');
        $this->assertSame('https://app.example.com', $result->headers['Access-Control-Allow-Origin']);
        $this->assertSame('Origin', $result->headers['Vary']);
    }

    public function testDisallowedOriginGetsNoAllowHeader()
    {
        $cors = new Cors(['allowOrigins' => ['https://app.example.com']]);
        $result = $cors->resolve('https://evil.com', 'GET');
        $this->assertFalse($result->isAllowed());
    }

    public function testWildcardWithoutCredentials()
    {
        $cors = new Cors(['allowOrigins' => ['*']]);
        $result = $cors->resolve('https://anything.test', 'GET');
        $this->assertSame('*', $result->headers['Access-Control-Allow-Origin']);
        $this->assertArrayNotHasKey('Vary', $result->headers);
    }

    public function testWildcardPlusCredentialsThrows()
    {
        $this->expectException(\InvalidArgumentException::class);
        new Cors(['allowOrigins' => ['*'], 'allowCredentials' => true]);
    }

    public function testCredentialsReflectExactOriginNotStar()
    {
        $cors = new Cors([
            'allowOrigins' => ['https://app.example.com'],
            'allowCredentials' => true,
        ]);
        $result = $cors->resolve('https://app.example.com', 'GET');
        $this->assertSame('https://app.example.com', $result->headers['Access-Control-Allow-Origin']);
        $this->assertSame('true', $result->headers['Access-Control-Allow-Credentials']);
    }

    public function testPreflightReturns204WithMethodsAndHeaders()
    {
        $cors = new Cors([
            'allowOrigins' => ['https://app.example.com'],
            'allowMethods' => ['GET', 'POST', 'DELETE'],
            'allowHeaders' => ['Content-Type', 'Authorization'],
            'maxAge' => 3600,
        ]);
        $result = $cors->resolve('https://app.example.com', 'OPTIONS', 'X-Custom');
        $this->assertTrue($result->isPreflight);
        $this->assertSame(204, $result->status);
        $this->assertSame('GET, POST, DELETE', $result->headers['Access-Control-Allow-Methods']);
        $this->assertSame('Content-Type, Authorization', $result->headers['Access-Control-Allow-Headers']);
        $this->assertSame('3600', $result->headers['Access-Control-Max-Age']);
    }

    public function testPreflightFromDisallowedOriginIs204WithoutAllowHeaders()
    {
        $cors = new Cors(['allowOrigins' => ['https://app.example.com']]);
        $result = $cors->resolve('https://evil.com', 'OPTIONS', null);
        $this->assertTrue($result->isPreflight);
        $this->assertSame(204, $result->status);
        $this->assertFalse($result->isAllowed());
    }

    public function testAllowHeadersWildcardReflectsRequestedHeaders()
    {
        $cors = new Cors([
            'allowOrigins' => ['https://app.example.com'],
            'allowHeaders' => ['*'],
        ]);
        $result = $cors->resolve('https://app.example.com', 'OPTIONS', 'X-Foo, X-Bar');
        $this->assertSame('X-Foo, X-Bar', $result->headers['Access-Control-Allow-Headers']);
    }

    public function testExposeHeaders()
    {
        $cors = new Cors([
            'allowOrigins' => ['https://app.example.com'],
            'exposeHeaders' => ['X-Total-Count', 'Link'],
        ]);
        $result = $cors->resolve('https://app.example.com', 'GET');
        $this->assertSame('X-Total-Count, Link', $result->headers['Access-Control-Expose-Headers']);
    }

    /** @dataProvider patternCases */
    public function testWildcardSubdomainPatterns(string $origin, bool $allowed)
    {
        $cors = new Cors(['allowOriginPatterns' => ['https://*.example.com']]);
        $result = $cors->resolve($origin, 'GET');
        $this->assertSame($allowed, $result->isAllowed(), $origin);
    }

    public function patternCases(): array
    {
        return [
            'subdomain'        => ['https://api.example.com', true],
            'another-sub'      => ['https://app.example.com', true],
            'apex-not-matched' => ['https://example.com', false],
            'evil-suffix'      => ['https://example.com.evil.com', false],
            'evil-prefix'      => ['https://evilexample.com', false],
            'wrong-scheme'     => ['http://api.example.com', false],
        ];
    }

    public function testHandleReadsServerArray()
    {
        $cors = new Cors(['allowOrigins' => ['https://app.example.com']]);
        $result = $cors->handle([
            'HTTP_ORIGIN' => 'https://app.example.com',
            'REQUEST_METHOD' => 'OPTIONS',
            'HTTP_ACCESS_CONTROL_REQUEST_HEADERS' => 'Authorization',
        ]);
        $this->assertTrue($result->isPreflight);
        $this->assertSame('https://app.example.com', $result->headers['Access-Control-Allow-Origin']);
    }

    public function testNoOriginHeaderMeansNoCors()
    {
        $cors = new Cors(['allowOrigins' => ['https://app.example.com']]);
        $result = $cors->resolve('', 'GET');
        $this->assertFalse($result->isAllowed());
    }
}

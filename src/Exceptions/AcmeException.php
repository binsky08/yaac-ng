<?php

namespace binsky\yaac\Exceptions;

use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * The ACME server answered with an error, usually an RFC 7807 problem document (RFC 8555, section 6.7)
 */
class AcmeException extends YaacException
{
    private ?array $problem;

    public function __construct(
        private RequestInterface  $request,
        private ResponseInterface $response,
        ?\Throwable               $previous = null
    )
    {
        $problem = json_decode((string)$response->getBody(), true);
        $this->problem = is_array($problem) ? $problem : null;

        $message = sprintf(
            'ACME request %s %s failed with HTTP status %d',
            $request->getMethod(),
            $request->getUri(),
            $response->getStatusCode()
        );
        if ($this->getType() !== null) {
            $message .= ': ' . $this->getType();
        }
        if ($this->getDetail() !== null) {
            $message .= ' (' . $this->getDetail() . ')';
        }

        parent::__construct($message, $response->getStatusCode(), $previous);
    }

    public function getRequest(): RequestInterface
    {
        return $this->request;
    }

    public function getResponse(): ResponseInterface
    {
        return $this->response;
    }

    public function getStatusCode(): int
    {
        return $this->response->getStatusCode();
    }

    /**
     * Problem type, e.g. "urn:ietf:params:acme:error:rejectedIdentifier"
     */
    public function getType(): ?string
    {
        return isset($this->problem['type']) && is_string($this->problem['type']) ? $this->problem['type'] : null;
    }

    public function getDetail(): ?string
    {
        return isset($this->problem['detail']) && is_string($this->problem['detail']) ? $this->problem['detail'] : null;
    }

    /**
     * The decoded problem document, null if the response did not contain JSON
     */
    public function getProblem(): ?array
    {
        return $this->problem;
    }
}

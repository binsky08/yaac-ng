<?php

namespace binsky\yaac\Exceptions;

use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * The ACME server answered with an error, usually an RFC 7807 problem document (RFC 8555, section 6.7)
 */
class AcmeException extends ProblemException
{
    public function __construct(
        private RequestInterface  $request,
        private ResponseInterface $response,
        ?\Throwable               $previous = null
    )
    {
        $problem = json_decode((string)$response->getBody(), true);

        parent::__construct(
            sprintf(
                'ACME request %s %s failed with HTTP status %d',
                $request->getMethod(),
                $request->getUri(),
                $response->getStatusCode()
            ),
            is_array($problem) ? $problem : null,
            $response->getStatusCode(),
            $previous
        );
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
}

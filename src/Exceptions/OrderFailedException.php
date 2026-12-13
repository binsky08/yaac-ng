<?php

namespace binsky\yaac\Exceptions;

/**
 * The order became invalid, e.g. because the CA failed to issue the certificate after finalization
 *
 * The problem document is the "error" of the order.
 */
class OrderFailedException extends ProblemException
{
    /**
     * @param string $orderUrl
     * @param array $order the decoded order object returned by the ACME server
     * @param \Throwable|null $previous
     */
    public function __construct(
        private readonly string $orderUrl,
        private readonly array  $order,
        ?\Throwable             $previous = null
    )
    {
        parent::__construct(
            sprintf('Could not obtain certificate, order %s is %s', $orderUrl, $order['status'] ?? 'unknown'),
            isset($order['error']) && is_array($order['error']) ? $order['error'] : null,
            0,
            $previous
        );
    }

    public function getOrderUrl(): string
    {
        return $this->orderUrl;
    }

    /**
     * The decoded order object
     */
    public function getOrderData(): array
    {
        return $this->order;
    }
}

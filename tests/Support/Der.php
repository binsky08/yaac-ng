<?php

namespace binsky\yaac\Tests\Support;

use RuntimeException;

/**
 * Tiny DER encoder/decoder, just enough for the tests:
 * building RSA public keys from a JWK and reading the subjectAltName DNS names from a CSR
 * (PHP's openssl extension cannot read CSR extensions).
 */
final class Der
{
    private const OID_SUBJECT_ALT_NAME = "\x06\x03\x55\x1d\x11";

    public static function sequence(string $content): string
    {
        return "\x30" . self::length(strlen($content)) . $content;
    }

    public static function integer(string $unsignedBigEndian): string
    {
        $bytes = ltrim($unsignedBigEndian, "\0");
        if ($bytes === '' || ord($bytes[0]) > 0x7f) {
            $bytes = "\0" . $bytes;
        }

        return "\x02" . self::length(strlen($bytes)) . $bytes;
    }

    public static function bitString(string $content): string
    {
        return "\x03" . self::length(strlen($content) + 1) . "\0" . $content;
    }

    /**
     * Return the dNSName entries of the subjectAltName extension in the given DER structure (CSR or certificate)
     *
     * @return string[]
     */
    public static function subjectAltDnsNames(string $der): array
    {
        $position = strpos($der, self::OID_SUBJECT_ALT_NAME);
        if ($position === false) {
            return [];
        }
        $offset = $position + strlen(self::OID_SUBJECT_ALT_NAME);

        $element = self::read($der, $offset);
        if ($element['tag'] === 0x01) { // optional "critical" BOOLEAN
            $element = self::read($der, $element['next']);
        }
        if ($element['tag'] !== 0x04) {
            throw new RuntimeException('Expected OCTET STRING in subjectAltName extension');
        }

        $generalNames = self::read($element['value'], 0);
        if ($generalNames['tag'] !== 0x30) {
            throw new RuntimeException('Expected SEQUENCE of GeneralNames');
        }

        $names = [];
        $offset = 0;
        while ($offset < strlen($generalNames['value'])) {
            $name = self::read($generalNames['value'], $offset);
            if ($name['tag'] === 0x82) { // [2] IMPLICIT IA5String dNSName
                $names[] = $name['value'];
            }
            $offset = $name['next'];
        }

        return $names;
    }

    /**
     * @return array{tag: int, value: string, next: int}
     */
    private static function read(string $data, int $offset): array
    {
        $tag = ord($data[$offset]);
        $length = ord($data[$offset + 1]);
        $offset += 2;
        if ($length & 0x80) {
            $lengthBytes = $length & 0x7f;
            $length = 0;
            for ($i = 0; $i < $lengthBytes; $i++) {
                $length = ($length << 8) | ord($data[$offset++]);
            }
        }

        return ['tag' => $tag, 'value' => substr($data, $offset, $length), 'next' => $offset + $length];
    }

    private static function length(int $length): string
    {
        if ($length < 0x80) {
            return chr($length);
        }
        $bytes = ltrim(pack('N', $length), "\0");

        return chr(0x80 | strlen($bytes)) . $bytes;
    }
}

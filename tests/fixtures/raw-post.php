<?php

declare(strict_types=1);

// A raw HTTP server for CurlTransportTest. POST /echo answers with what it received, /drop closes the connection
// after the whole request without an answer, /redirect sends the client to /echo, /large streams 2 MiB.
$server = stream_socket_server('tcp://' . $argv[1]);
if ($server === false) {
    exit(1);
}
while (($client = @stream_socket_accept($server, -1)) !== false) {
    stream_set_timeout($client, 2);
    $request = (string) fgets($client);
    $head = '';
    $length = 0;
    while (($line = fgets($client)) !== false && trim($line) !== '') {
        $head .= $line;
        if (stripos($line, 'content-length:') === 0) {
            $length = (int) substr($line, 15);
        }
    }
    $body = $length > 0 ? (string) stream_get_contents($client, $length) : '';
    $path = explode(' ', $request)[1] ?? '';
    if ($path === '/echo') {
        $answer = json_encode(['line' => trim($request), 'head' => $head, 'body' => $body]);
        fwrite($client, "HTTP/1.1 100 Continue\r\nX-Interim: 1\r\n\r\nHTTP/1.1 201 Created\r\nX-Two: a\r\nx-two: b\r\n"
            . 'Content-Length: ' . strlen($answer) . "\r\nConnection: close\r\n\r\n$answer");
    } elseif ($path === '/redirect') {
        fwrite($client, "HTTP/1.1 307 Temporary Redirect\r\nLocation: /echo\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    } elseif ($path === '/large') {
        fwrite($client, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
        for ($i = 0; $i < 32; $i++) {
            if (@fwrite($client, str_repeat(' ', 65536)) === false) {
                break;
            }
        }
    }
    fclose($client);
}

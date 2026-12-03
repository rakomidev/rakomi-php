<?php

declare(strict_types=1);

// A raw HTTP server for FetchTest: answers GET /<code> with exactly the status line "HTTP/1.1 <code> Odd",
// whatever the code, so the status line under test does not depend on the built-in PHP server.
$server = stream_socket_server('tcp://' . $argv[1]);
if ($server === false) {
    exit(1);
}
while (($client = @stream_socket_accept($server, -1)) !== false) {
    $request = (string) fgets($client);
    while (($line = fgets($client)) !== false && trim($line) !== '') {
    }
    $code = preg_match('#^GET /([0-9]+) #', $request, $match) === 1 ? $match[1] : '500';
    fwrite($client, "HTTP/1.1 $code Odd\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
    fclose($client);
}

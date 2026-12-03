<?php

declare(strict_types=1);

// Router for the built-in PHP server used by FetchTest.
switch (parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH)) {
    case '/ok':
        header('Content-Type: application/json');
        echo '{"ok":true}';
        break;
    case '/redirect':
        header('Location: /ok', true, 302);
        break;
    case '/not-found':
        http_response_code(404);
        break;
    case '/large':
        // No Content-Length: the body is sent chunked, so only the streaming cap can stop it.
        header('Content-Type: application/json');
        $chunk = str_repeat(' ', 65536);
        for ($i = 0; $i < 20; $i++) {
            echo $chunk;
            flush();
        }
        break;
    case '/slow':
        sleep(3);
        echo '{}';
        break;
    default:
        http_response_code(500);
}

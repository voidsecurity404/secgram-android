/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

// Small requests to services. Redirects are never followed: the API key in
// the headers must not go to another server.
final class Http {

    static final int MAX_RESPONSE = 4 * 1024 * 1024;

    static final class Response {
        int code;
        String body = "";
        byte[] raw = new byte[0];
        String location = "";
        String contentType = "";
        boolean truncated;
    }

    private Http() {
    }

    // headers: name, value, name, value…
    static Response request(String method, String url, byte[] body, String contentType, String... headers) throws IOException {
        final HttpURLConnection connection = (HttpURLConnection) new URL(url).openConnection();
        try {
            connection.setInstanceFollowRedirects(false);
            connection.setRequestMethod(method);
            connection.setConnectTimeout(15000);
            connection.setReadTimeout(30000);
            connection.setRequestProperty("User-Agent", "Mozilla/5.0 (Linux; Android 14) SecGram");
            for (int i = 0; i + 1 < headers.length; i += 2) {
                connection.setRequestProperty(headers[i], headers[i + 1]);
            }
            if (body != null) {
                connection.setDoOutput(true);
                connection.setRequestProperty("Content-Type", contentType);
                connection.setFixedLengthStreamingMode(body.length);
                try (OutputStream out = connection.getOutputStream()) {
                    out.write(body);
                }
            }
            final Response response = new Response();
            response.code = connection.getResponseCode();
            response.location = string(connection.getHeaderField("Location"));
            response.contentType = string(connection.getContentType());
            final InputStream in = response.code >= 400 ? connection.getErrorStream() : connection.getInputStream();
            if (in != null) {
                final ByteArrayOutputStream out = new ByteArrayOutputStream();
                final byte[] buffer = new byte[16384];
                int n;
                while ((n = in.read(buffer)) > 0) {
                    final int allowed = Math.min(n, MAX_RESPONSE - out.size());
                    out.write(buffer, 0, allowed);
                    if (allowed < n) {
                        response.truncated = true;
                        break;
                    }
                }
                in.close();
                response.raw = out.toByteArray();
                response.body = new String(response.raw, StandardCharsets.UTF_8);
            }
            return response;
        } finally {
            connection.disconnect();
        }
    }

    private static String string(String value) {
        return value == null ? "" : value;
    }

    // What went wrong, in words the user can act on.
    static String error(int code) {
        switch (code) {
            case 401:
            case 403:
                return "ключ API не принят или нет прав (" + code + ")";
            case 404:
                return "адрес не найден (404)";
            case 429:
                return "лимит запросов исчерпан, попробуйте позже (429)";
            default:
                return "ошибка сервиса (" + code + ")";
        }
    }
}

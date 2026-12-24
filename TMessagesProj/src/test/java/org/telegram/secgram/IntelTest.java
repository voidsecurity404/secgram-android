/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import static org.junit.Assert.*;

import org.json.JSONObject;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;

public class IntelTest {

    // Answers one prepared response to every request and remembers the last.
    private ServerSocket server;
    private volatile String answer = "";
    private volatile String request = "";

    @Before
    public void start() throws Exception {
        server = new ServerSocket(0, 10, InetAddress.getByName("127.0.0.1"));
        final Thread thread = new Thread(() -> {
            while (!server.isClosed()) {
                try (Socket socket = server.accept()) {
                    final InputStream in = socket.getInputStream();
                    final ByteArrayOutputStream data = new ByteArrayOutputStream();
                    int length = -1;
                    int headEnd = -1;
                    int b;
                    while ((headEnd < 0 || data.size() < headEnd + length) && (b = in.read()) >= 0) {
                        data.write(b);
                        if (headEnd < 0 && data.toString("UTF-8").endsWith("\r\n\r\n")) {
                            headEnd = data.size();
                            final java.util.regex.Matcher m = java.util.regex.Pattern.compile("(?i)content-length: (\\d+)").matcher(data.toString("UTF-8"));
                            length = m.find() ? Integer.parseInt(m.group(1)) : 0;
                        }
                    }
                    request = data.toString("UTF-8");
                    socket.getOutputStream().write(answer.getBytes(StandardCharsets.UTF_8));
                } catch (Exception ignore) {
                }
            }
        });
        thread.setDaemon(true);
        thread.start();
        ThreatIntel.vtBase = base() + "/vt/";
        ThreatIntel.abuseBase = base() + "/ab/";
        ThreatIntel.urlhausBase = base() + "/uh/";
        ThreatIntel.nvdBase = base() + "/nvd";
        ThreatIntel.epssBase = base() + "/epss";
        ThreatIntel.forget();
    }

    @After
    public void stop() throws Exception {
        server.close();
    }

    private String base() {
        return "http://127.0.0.1:" + server.getLocalPort();
    }

    private void reply(int code, String body) {
        answer = "HTTP/1.1 " + code + " X\r\nContent-Type: application/json\r\nContent-Length: " + body.getBytes(StandardCharsets.UTF_8).length + "\r\nConnection: close\r\n\r\n" + body;
    }

    static String resource(String name) throws Exception {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (InputStream in = IntelTest.class.getResourceAsStream("/secgram/" + name)) {
            int b;
            while ((b = in.read()) >= 0) {
                out.write(b);
            }
        }
        return out.toString("UTF-8");
    }

    @Test
    public void virusTotalVerdicts() throws Exception {
        reply(200, "{\"data\":{\"attributes\":{\"last_analysis_stats\":{\"malicious\":12,\"suspicious\":1,\"harmless\":50,\"undetected\":7},\"creation_date\":1700000000}}}");
        final ThreatIntel.Answer bad = ThreatIntel.virusTotal("domain", "evil.top", "KEY1");
        assertEquals(Finding.Severity.CRITICAL, bad.severity);
        assertTrue(bad.text, bad.text.contains("12 из 70") && bad.text.contains("2023-11-14"));
        assertTrue(request, request.startsWith("GET /vt/domains/evil.top ") && request.contains("x-apikey: KEY1"));
        reply(404, "{}");
        assertEquals(Finding.Severity.INFO, ThreatIntel.virusTotal("url", "http://a.b/?q=ы", "K").severity);
        assertTrue(request, request.startsWith("GET /vt/urls/aHR0cDovL2EuYi8_cT3Riw "));
    }

    @Test
    public void errorsAreExplainedAndNotCached() throws Exception {
        final List<IocExtractor.Ioc> iocs = IocExtractor.extract("evil.top");
        final Finding.Severity[] max = { Finding.Severity.INFO };
        reply(401, "{}");
        assertTrue(ThreatIntel.check(iocs, "K", "", "", max).contains("ключ API не принят"));
        reply(429, "{}");
        assertTrue(ThreatIntel.check(iocs, "K", "", "", max).contains("лимит"));
        reply(200, "not json");
        assertTrue(ThreatIntel.check(iocs, "K", "", "", max).contains("⚠"));
        reply(200, "{\"data\":{\"attributes\":{\"last_analysis_stats\":{\"malicious\":3}}}}");
        assertTrue(ThreatIntel.check(iocs, "K", "", "", max).contains("3 из 3"));
        assertEquals(Finding.Severity.HIGH, max[0]);
        reply(500, "{}");
        assertTrue("second time from the cache", ThreatIntel.check(iocs, "K", "", "", max).contains("3 из 3"));
        assertTrue(ThreatIntel.check(iocs, "", "", "", max).contains("нет ключа"));
    }

    @Test
    public void privateAddressesAreNeverSent() {
        request = "";
        final Finding.Severity[] max = { Finding.Severity.INFO };
        final String text = ThreatIntel.check(IocExtractor.extract("10.0.0.5 192.168.1.1 @someone user@corp.uz"), "K", "K", "K", max);
        assertTrue(text, text.contains("нет индикаторов"));
        assertEquals("", request);
    }

    @Test
    public void redirectDoesNotLeakTheKey() throws Exception {
        answer = "HTTP/1.1 302 X\r\nLocation: " + base() + "/stolen\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        try {
            ThreatIntel.virusTotal("domain", "evil.top", "KEY1");
            fail();
        } catch (Exception expected) {
        }
        assertTrue(request, request.startsWith("GET /vt/"));
    }

    @Test
    public void abuseIpDbAndUrlhaus() throws Exception {
        reply(200, "{\"data\":{\"abuseConfidenceScore\":88,\"totalReports\":41,\"countryCode\":\"NL\",\"isp\":null,\"isTor\":true}}");
        final ThreatIntel.Answer ip = ThreatIntel.abuseIpDb("185.1.1.1", "K2");
        assertEquals(Finding.Severity.CRITICAL, ip.severity);
        assertTrue(ip.text, ip.text.contains("88%") && ip.text.contains("NL") && ip.text.contains("Tor") && !ip.text.contains("null"));
        reply(200, "{\"query_status\":\"no_results\"}");
        assertEquals(Finding.Severity.INFO, ThreatIntel.urlhaus("domain", "ok.uz", "K3").severity);
        assertTrue(request, request.startsWith("POST /uh/host/ ") && request.contains("Auth-Key: K3") && request.endsWith("\r\n\r\nhost=ok.uz"));
        reply(200, "{\"query_status\":\"ok\",\"url_count\":\"2\",\"urls\":[{\"url_status\":\"offline\"},{\"url_status\":\"online\"}]}");
        final ThreatIntel.Answer host = ThreatIntel.urlhaus("ipv4", "185.1.1.1", "K3");
        assertEquals(Finding.Severity.CRITICAL, host.severity);
        assertTrue(host.text, host.text.contains("АКТИВЕН"));
    }

    @Test
    public void cveCardFromRealAnswers() throws Exception {
        final ThreatIntel.CveCard card = ThreatIntel.parseCve("CVE-2021-44228", resource("nvd.json"), resource("epss.json"));
        assertEquals(Finding.Severity.CRITICAL, card.severity);
        assertTrue(card.text, card.text.contains("CVSS 3.1: 10.0 CRITICAL"));
        assertTrue(card.text, card.text.contains("EPSS: 100.0%"));
        assertTrue(card.text, card.text.contains("KEV: используется в реальных атаках (с 2021-12-10)"));
        assertTrue(card.text, card.text.contains("CWE-") && card.text.contains("Log4j2"));
        assertTrue(ThreatIntel.parseCve("CVE-2099-0001", "{\"vulnerabilities\":[]}", "").text.contains("нет"));
        final ThreatIntel.CveCard fresh = ThreatIntel.parseCve("CVE-2026-1", "{\"vulnerabilities\":[{\"cve\":{\"id\":\"CVE-2026-1\",\"published\":\"\",\"metrics\":{}}}]}", "");
        assertTrue(fresh.text, fresh.text.contains("оценки пока нет"));
    }

    @Test
    public void mispAndTheHiveRequests() throws Exception {
        final List<IocExtractor.Ioc> iocs = IocExtractor.extract("evil.top 185.1.1.1");
        reply(200, "{\"Event\":{\"id\":\"77\"}}");
        assertEquals(base() + "/events/view/77", SocPush.misp(base() + "/", "MK", "Фишинг", iocs));
        assertTrue(request, request.startsWith("POST /events/add ") && request.contains("Authorization: MK"));
        final JSONObject event = new JSONObject(request.substring(request.indexOf("\r\n\r\n"))).getJSONObject("Event");
        assertEquals("Фишинг", event.getString("info"));
        assertEquals(2, event.getJSONArray("Attribute").length());
        reply(201, "{\"_id\":\"~9\"}");
        assertEquals(base() + "/alerts/~9/details", SocPush.theHive(base(), "HK", "T", "D", iocs));
        assertTrue(request, request.contains("Authorization: Bearer HK"));
        final JSONObject alert = new JSONObject(request.substring(request.indexOf("\r\n\r\n")));
        for (String field : new String[] { "type", "source", "sourceRef", "title", "description" }) {
            assertFalse(field, alert.getString(field).isEmpty());
        }
        reply(403, "{\"message\":\"No permission\"}");
        try {
            SocPush.misp(base(), "MK", "x", iocs);
            fail();
        } catch (Exception e) {
            assertTrue(e.getMessage(), e.getMessage().contains("No permission"));
        }
        reply(200, "{}");
        try {
            SocPush.misp(base(), "MK", "x", iocs);
            fail("not confirmed");
        } catch (Exception expected) {
        }
    }

    @Test
    public void stixIsComplete() throws Exception {
        final JSONObject bundle = new JSONObject(SecGramTools.formatIocs(Collections.singletonList(new IocExtractor.Ioc("domain", "evil.top")), "stix"));
        assertEquals("[domain-name:value = 'evil.top']", bundle.getJSONArray("objects").getJSONObject(0).getString("pattern"));
    }
}

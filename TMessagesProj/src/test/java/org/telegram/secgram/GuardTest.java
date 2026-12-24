/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import static org.junit.Assert.*;

import org.junit.Test;
import org.telegram.tgnet.TLRPC;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;

public class GuardTest {

    // ----------------------------------------------------------- Watchlist

    private static String found(String list, String text) {
        final WatchTerms.Hit hit = WatchTerms.match(WatchTerms.parse(list), text);
        return hit == null ? null : hit.found;
    }

    @Test
    public void watchTerms() {
        assertEquals("mycompany.uz", found("mycompany.uz", "пробили MyCompany[.]uz"));
        assertEquals("Пароль", found("# comment\n\nre:пароль|parol", "Пароль утёк"));
        assertNull(found("mycompany.uz", "ничего"));
        assertNull(found("", "text"));
        assertNull(found("!", "text"));
        final WatchTerms.Hit hit = WatchTerms.match(WatchTerms.parse("утечка\n!база"), "утечка: база клиентов");
        assertTrue(hit.term.important);
        assertEquals("база", hit.found);
        assertEquals(Arrays.asList("re:(", "brand:nodot", "!re:["), WatchTerms.wrongLines("ok\nre:(\n#x\nbrand:nodot\n!re:[\nbrand:a.uz"));
    }

    @Test
    public void imitationsOfABrand() {
        final String brand = "brand:paycom.uz";
        for (String fake : new String[] { "payc0m.uz", "paycom-login.top", "https://paycom.uz.evil.top/x", "pаycоm.uz", "paycorn.uz", "paycom.com", "xn--pycm-53d0g.uz", "secure-paycom.ru", "pay\u0441om.uz" }) {
            assertNotNull(fake, found(brand, "зайдите " + fake + " срочно"));
        }
        for (String good : new String[] { "paycom.uz", "https://my.paycom.uz/pay", "click.uz", "example.com", "admin@paycom.uz", "telegram.org", "слово.слово", "1.2.3.4" }) {
            assertNull(good, found(brand, "зайдите " + good + " срочно"));
        }
    }

    // -------------------------------------------------------------- Secrets

    private static void secret(String expected, String text) {
        final List<String> found = SecretGuard.find(text);
        assertFalse("nothing in: " + text, found.isEmpty());
        assertTrue(found.toString(), found.toString().contains(expected));
    }

    @Test
    public void secretsAreFound() {
        secret("закрытый ключ", "-----BEGIN OPENSSH " + "PRIVATE KEY-----\nabc");
        secret("закрытый ключ", "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----");
        secret("AWS", "AKIA" + "ABCDEFGHIJKLMNOP");
        secret("GitHub", "token ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789");
        secret("бота Telegram", "123456789:AA" + "abcdefghijklmnopqrstuvwxyz0123456");
        secret("JWT", "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0In0." + "abcdefghijklmnop");
        secret("пароль в адресе", "postgres://admin:" + "S3cret@db.local/x");
        secret("пароль", "Пароль: Qwerty" + "123!");
        secret("пароль", "password=hunter" + "22");
        secret("номер карты", "карта 4111 1111 1111 1111");
        secret("номер карты", "8600-1234-5678-9012 Uzcard");
    }

    @Test
    public void ordinaryTextIsNotASecret() {
        for (String text : new String[] {
            "Привет, как дела?", "Забыл пароль: помогите", "пароль: придумайте сами", "password: https://site.uz/reset", "Позвони +998 90 123 45 67",
            "Заказ 1234567890123456", "4111 1111 1111 1112", "https://t.me/joinchat/AAAAAEabcdefghijklmnop", "commit 9fceb02d0ae598e95dc970b74767f19372d61af8",
            "18600123456789012345", "время 12:34:56, id 123456789:тест", "https://user@site.uz/path", "Password: ********",
        }) {
            assertEquals(text, Collections.emptyList(), SecretGuard.find(text));
        }
    }

    @Test
    public void secretsAreMaskedAndFilesKnown() {
        final String all = SecretGuard.find("password=VerySecret" + "Value1 4111111111111111").toString();
        assertFalse(all, all.contains("Value1") || all.contains("411111111"));
        for (String name : new String[] { "id_rsa", ".env", "server.pem", "KEY.PFX", "db.kdbx", ".env.production" }) {
            assertTrue(name, SecretGuard.isSecretFile(name));
        }
        for (String name : new String[] { "photo.jpg", "id_rsa.pub", "keynote.pdf", "monkey", "environment.txt" }) {
            assertFalse(name, SecretGuard.isSecretFile(name));
        }
        assertFalse(SecretGuard.isSecretFile(null));
    }

    @Test(timeout = 5000)
    public void longTextsAreFast() {
        final StringBuilder b = new StringBuilder();
        for (int i = 0; i < 20000; ++i) {
            b.append(i % 7 == 0 ? "a.b-" : i % 3 == 0 ? "1 " : "eyJ");
        }
        SecretGuard.find(b.toString());
        WatchTerms.match(WatchTerms.parse("brand:paycom.uz\n!слово"), b.toString());
    }

    // ------------------------------------------------------------- Sessions

    private static TLRPC.TL_authorization session(long hash, boolean current) {
        final TLRPC.TL_authorization result = new TLRPC.TL_authorization();
        result.hash = hash;
        result.current = current;
        result.device_model = "Desktop";
        return result;
    }

    @Test
    public void onlyNewSessionsAreReported() {
        final List<TLRPC.TL_authorization> sessions = Arrays.asList(session(0, true), session(5, false), session(6, false));
        assertTrue("first check", SessionGuard.fresh(sessions, null).isEmpty());
        final List<TLRPC.TL_authorization> fresh = SessionGuard.fresh(sessions, new HashSet<>(Arrays.asList("0", "5")));
        assertEquals(1, fresh.size());
        assertEquals(6, fresh.get(0).hash);
        fresh.get(0).password_pending = true;
        assertTrue(SessionGuard.describe(fresh.get(0)).contains("облачный пароль"));
    }

    // ------------------------------------------------------------------ PIN

    @Test
    public void panicPinHash() throws Exception {
        final byte[] salt = { 1, 2, -3, 127, -128 };
        assertArrayEquals(salt, PanicPin.unhex(EvidenceZip.hex(salt)));
        assertEquals(PanicPin.hash("1234", salt), PanicPin.hash("1234", salt));
        assertNotEquals(PanicPin.hash("1234", salt), PanicPin.hash("1235", salt));
        assertNull(PanicPin.problem("1234", true));
        assertNotNull(PanicPin.problem("12345", true));
        assertNotNull(PanicPin.problem("abcd", true));
        assertNull(PanicPin.problem("abcd", false));
    }

    @Test
    public void addressInUrlIsNotADomain() {
        final StringBuilder types = new StringBuilder();
        for (IocExtractor.Ioc ioc : IocExtractor.extract("http://10.0.0.7/x")) {
            types.append(ioc.type).append(ThreatIntel.checkable(ioc)).append(' ');
        }
        assertEquals("urlfalse ipv4false ", types.toString());
    }
}

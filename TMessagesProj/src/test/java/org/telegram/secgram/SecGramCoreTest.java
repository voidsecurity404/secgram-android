/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.telegram.tgnet.TLRPC;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Random;

public class SecGramCoreTest {

    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

    private static boolean high(String url) {
        return UrlAnalyzer.analyze(url).atLeast(Finding.Severity.HIGH);
    }

    private static boolean warns(String url) {
        return UrlAnalyzer.analyze(url).atLeast(Finding.Severity.WARNING);
    }

    // ------------------------------------------------------------- Links

    @Test
    public void hostIsFoundInUrlsJavaUriRejects() {
        assertEquals("evil.com", UrlAnalyzer.analyze("https://evil.com/?a=|b").asciiHost);
        assertEquals("evil.com", UrlAnalyzer.analyze("https://evil.com/a b{c}").asciiHost);
        assertEquals("evil.com", UrlAnalyzer.analyze("https://evil.com\\@google.com/").asciiHost);
        assertEquals("evil.com", UrlAnalyzer.analyze("evil.com/?u=https://google.com").asciiHost);
    }

    @Test
    public void userInfoTrickIsFound() {
        assertTrue(high("https://google.com@evil.com/"));
        assertEquals("evil.com", UrlAnalyzer.analyze("https://google.com@x@evil.com/").asciiHost);
        assertTrue(high("https://google.com@\u0435vil.com/"));
    }

    @Test
    public void ordinarySitesAreNotAccused() {
        for (String url : new String[] {
            "https://payment.example.com/", "https://finance.yahoo.com/", "https://apply.example.com/",
            "https://pineapple.com/", "https://fonts.googleapis.com/css", "https://anorbank.uz/",
            "https://accounts.google.com/signin/v2", "https://github.com/login" }) {
            assertFalse(url, warns(url));
        }
    }

    @Test
    public void imitationsAreStillFound() {
        for (String url : new String[] {
            "https://telegram-premium.top/", "https://te1egram.org/", "https://b1nance.com/", "https://paypa1.com/",
            "https://payme-uz.com/", "https://netf1ix.com/", "https://\u0430pple.com/", "http://0x7f000001/", "javascript:alert(1)" }) {
            assertTrue(url, high(url));
        }
    }

    @Test
    public void nestedRedirectsAreBounded() {
        final StringBuilder url = new StringBuilder();
        for (int i = 0; i < 250; ++i) {
            url.append("https://a").append(i).append(".com/?u=");
        }
        assertTrue(UrlAnalyzer.analyze(url + "https://end.com").findings.size() < 30);
    }

    // ------------------------------------------------------------- Files

    private static byte[] box(String type, byte[]... body) throws Exception {
        final ByteArrayOutputStream all = new ByteArrayOutputStream();
        for (byte[] part : body) {
            all.write(part);
        }
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        final DataOutputStream data = new DataOutputStream(out);
        data.writeInt(all.size() + 8);
        data.write(type.getBytes(StandardCharsets.US_ASCII));
        data.write(all.toByteArray());
        return out.toByteArray();
    }

    private static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] concat(byte[]... parts) throws Exception {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.write(part);
        }
        return out.toByteArray();
    }

    private byte[] strip(String name, byte[] data) throws Exception {
        final File file = folder.newFile(name);
        Files.write(file.toPath(), data);
        final String result = MetadataStripper.stripIfNeeded(file.getAbsolutePath(), folder.getRoot());
        assertArrayEquals("the original must not change", data, Files.readAllBytes(file.toPath()));
        return Files.readAllBytes(new File(result).toPath());
    }

    @Test
    public void heicAndMusicAreNotDamaged() throws Exception {
        final byte[] heic = concat(box("ftyp", ascii("heic"), new byte[4], ascii("mif1heic")), box("meta", ascii("item locations")), box("mdat", new byte[40]));
        assertArrayEquals(heic, strip("photo.heic", heic));
        final byte[] m4a = concat(box("ftyp", ascii("M4A "), new byte[4]), box("moov", box("udta", ascii("title and artist"))), box("mdat", new byte[40]));
        assertArrayEquals(m4a, strip("song.m4a", m4a));
    }

    @Test
    public void videoLocationIsRemoved() throws Exception {
        final byte[] mp4 = concat(box("ftyp", ascii("isom"), new byte[4]), box("moov", box("mvhd", ascii("keep")), box("udta", ascii("+41.31+069.24/"))), box("mdat", ascii("frames")));
        final byte[] clean = strip("video.mp4", mp4);
        final String text = new String(clean, StandardCharsets.ISO_8859_1);
        assertEquals(mp4.length, clean.length);
        assertFalse(text.contains("+41.31"));
        assertTrue(text.contains("keep") && text.contains("frames"));
    }

    @Test
    public void jpegExifWithBadOffsetIsRemoved() throws Exception {
        final byte[] exif = { 'E', 'x', 'i', 'f', 0, 0, 'I', 'I', 0x2A, 0, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 0x7F, 'G', 'P', 'S', '!' };
        final byte[] jpeg = concat(new byte[] { (byte) 0xFF, (byte) 0xD8, (byte) 0xFF, (byte) 0xE1, 0, (byte) (exif.length + 2) }, exif,
            new byte[] { (byte) 0xFF, (byte) 0xDA, 0, 2, 1, 2, 3, (byte) 0xFF, (byte) 0xD9 });
        assertFalse(new String(strip("a.jpg", jpeg), StandardCharsets.ISO_8859_1).contains("GPS!"));
    }

    @Test
    public void ordinaryPdfIsNotAccused() throws Exception {
        final byte[] noise = new byte[20 * 1024 * 1024];
        new Random(1).nextBytes(noise);
        final byte[] pdf = concat(ascii("%PDF-1.7\n1 0 obj<</BaseFont/AAAAAA+Times#20New#20Roman/Length 1>>\nstream\n"), noise, ascii("\nendstream endobj"));
        assertFalse(ContainerAnalyzer.analyze(pdf).atLeast(Finding.Severity.NOTICE));
    }

    @Test
    public void dangerousPdfIsFound() {
        assertTrue(ContainerAnalyzer.analyze(ascii("%PDF-1.7\n<</OpenAction<</S/JavaScript/JS(app.alert)>>>>")).atLeast(Finding.Severity.HIGH));
        assertTrue(ContainerAnalyzer.analyze(ascii("%PDF-1.7\n<</S/#4aavaScript/J#53(x)>>")).atLeast(Finding.Severity.HIGH));
        assertTrue(ContainerAnalyzer.analyze(ascii("%PDF-1.7\n%>>stream\n<</S/Launch>>\nendstream")).atLeast(Finding.Severity.CRITICAL));
    }

    @Test(timeout = 15000)
    public void hostileMacroFileDoesNotHang() {
        final byte[] data = new byte[4 * 1024 * 1024];
        for (int i = 0; i + 2 < data.length; i += 3) {
            data[i] = 0x01;
            data[i + 1] = (byte) 0xFF;
            data[i + 2] = (byte) 0x3F;
        }
        ContainerAnalyzer.analyzeMacros(data);
    }

    // ----------------------------------------------------- Edits, phone

    private static TLRPC.Message message(String text) {
        final TLRPC.TL_message result = new TLRPC.TL_message();
        result.message = text;
        return result;
    }

    @Test
    public void editHistoryIsBoundedAndKeepsFormatting() {
        TLRPC.Message old = message("v0");
        for (int i = 1; i <= 500; ++i) {
            final TLRPC.Message next = message("counter " + i);
            SecGramHistory.appendHistory(next, old, "time");
            old = next;
        }
        assertTrue(old.message.length() < 12000);
        assertTrue(old.message.contains("counter 499"));
        for (TLRPC.MessageEntity entity : old.entities) {
            assertTrue(entity.offset >= 0 && entity.length > 0 && entity.offset + entity.length <= old.message.length());
        }
        // A reaction or a button changes nothing in the text.
        final TLRPC.Message same = message("counter 500");
        SecGramHistory.appendHistory(same, old, "time");
        assertEquals(old.message, same.message);
        assertEquals(old.entities.size(), same.entities.size());
    }

    @Test
    public void phoneWithoutSpacesIsMasked() {
        assertEquals("+998 \u2022\u2022 \u2022\u2022\u2022 \u2022\u2022 67", SecGramConfirm.mask("+998 90 123 45 67"));
        assertNotEquals("+998901234567", SecGramConfirm.mask("+998901234567"));
    }

    @Test
    public void versionsCompare() {
        assertTrue(SecGramUpdater.compare("1.0.10", "1.0.9") > 0);
        assertEquals(0, SecGramUpdater.compare("v1.0", "1.0.0"));
    }

    @Test
    public void mitreTacticsLinkIsRight() {
        final String url = SecGramTools.mitreUrl("TA0001");
        assertEquals("https://attack.mitre.org/tactics/TA0001/", url);
        assertEquals("https://attack.mitre.org/techniques/T1059/001/", SecGramTools.mitreUrl("T1059.001"));
        assertFalse(Arrays.asList(url).isEmpty());
    }
}

/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import static org.junit.Assert.*;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

public class CaseTest {

    private static final SecretKey KEY = new SecretKeySpec(new byte[32], "AES");

    private static byte[] encrypt(byte[] data) throws Exception {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        Vault.encrypt(new ByteArrayInputStream(data), out, KEY);
        return out.toByteArray();
    }

    private static byte[] decrypt(byte[] data, SecretKey key) throws Exception {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        Vault.decrypt(new ByteArrayInputStream(data), out, key);
        return out.toByteArray();
    }

    private static void assertRejected(byte[] data, SecretKey key) {
        try {
            decrypt(data, key);
        } catch (Exception e) {
            return;
        }
        fail("accepted damaged data");
    }

    @Test
    public void vaultKeepsDataOfAnySize() throws Exception {
        final int chunk = 1 << 18;
        for (int size : new int[] { 0, 1, chunk - 1, chunk, chunk + 1, 2 * chunk, 3 * chunk + 7 }) {
            final byte[] data = new byte[size];
            new Random(size).nextBytes(data);
            assertArrayEquals("size " + size, data, decrypt(encrypt(data), KEY));
        }
    }

    @Test
    public void vaultRejectsChangedData() throws Exception {
        final byte[] data = new byte[(1 << 18) * 2 + 100];
        final byte[] good = encrypt(data);
        final int chunk = 5 + (1 << 18) + 16;
        final byte[] flipped = good.clone();
        flipped[good.length / 2] ^= 1;
        assertRejected(flipped, KEY);
        assertRejected(Arrays.copyOf(good, 12 + chunk), KEY); // Cut at a chunk border.
        assertRejected(Arrays.copyOf(good, good.length + 1), KEY);
        final byte[] marked = Arrays.copyOf(good, 12 + chunk);
        marked[16] = 1; // The first chunk pretends to be the last.
        assertRejected(marked, KEY);
        final byte[] swapped = good.clone();
        System.arraycopy(good, 12, swapped, 12 + chunk, chunk);
        System.arraycopy(good, 12 + chunk, swapped, 12, chunk);
        assertRejected(swapped, KEY);
        final byte[] other = new byte[32];
        other[0] = 1;
        assertRejected(good, new SecretKeySpec(other, "AES"));
        assertFalse(new String(encrypt("secret text".getBytes()), "ISO-8859-1").contains("secret"));
    }

    @Test
    public void failedWriteKeepsTheOldFile() throws Exception {
        final File file = File.createTempFile("vault", "");
        Vault.write(file, new ByteArrayInputStream("old".getBytes()), KEY);
        try {
            Vault.write(file, new java.io.InputStream() {
                @Override
                public int read() throws java.io.IOException {
                    throw new java.io.IOException("disk");
                }
            }, KEY);
            fail();
        } catch (java.io.IOException expected) {
        }
        assertEquals("old", new String(decrypt(SecGramUtils.readFully(file), KEY)));
        assertFalse(new File(file.getPath() + ".tmp").exists());
        file.delete();
    }

    static Case.Item message(int id, long time, String text) {
        final Case.Item item = new Case.Item();
        item.type = "message";
        item.chatId = -100500;
        item.chat = "Чат <b>";
        item.sender = "Иван";
        item.messageId = id;
        item.time = time;
        item.text = text;
        return item;
    }

    @Test
    public void casesSurviveSaving() throws Exception {
        final Case first = new Case();
        first.title = "Фишинг «банк»\n\"1\"";
        first.status = 2;
        first.priority = 3;
        first.created = 1234567890123L;
        assertTrue(first.add(message(5, 2000, "см. hxxps://evil[.]top/a 😀")));
        final List<Case> list = CaseStore.parse(CaseStore.serialize(Arrays.asList(first, new Case())));
        assertEquals(2, list.size());
        assertEquals(first.toJson().toString(), list.get(0).toJson().toString());
        assertEquals(-100500, list.get(0).items.get(0).chatId);
    }

    @Test
    public void caseHasNoDuplicatesAndIsOrdered() {
        final Case c = new Case();
        assertTrue(c.add(message(2, 3000, "b")));
        assertTrue(c.add(message(1, 1000, "a")));
        assertFalse(c.add(message(2, 3000, "b")));
        final Case.Item note = new Case.Item();
        note.added = 2000;
        assertTrue(c.add(note));
        final List<Case.Item> timeline = c.timeline();
        assertEquals("a", timeline.get(0).text);
        assertEquals("note", timeline.get(1).type);
        assertEquals("b", timeline.get(2).text);
    }

    @Test
    public void casesAreLinkedByIndicators() {
        final Case a = new Case();
        a.title = "A";
        a.add(message(1, 1, "http://evil.top/x"));
        final Case b = new Case();
        b.title = "B";
        b.add(message(9, 1, "видел evil[.]top и 8.8.8.8"));
        final Case c = new Case();
        c.add(message(3, 1, "ничего"));
        assertEquals("{domain: evil[.]top=[B]}", a.sharedWith(Arrays.asList(a, b, c)).toString());
        assertTrue(c.sharedWith(Arrays.asList(a, b, c)).isEmpty());
    }

    @Test
    public void reportIsCompleteAndSafe() {
        final Case c = new Case();
        c.title = "<script>alert(1)</script>";
        c.add(message(1, 1700000000000L, "<img src=x> https://evil.top/a?b=1&c=2"));
        final Case.Item file = new Case.Item();
        file.type = "file";
        file.fileName = "a\"b.apk";
        file.sha256 = "ab12";
        file.added = 1700000001000L;
        c.add(file);
        final java.util.Map<String, List<String>> shared = new java.util.LinkedHashMap<>();
        shared.put("domain: evil[.]top", Arrays.asList("B"));
        final String html = CaseReport.html(c, shared, "SOC & Co", 1700000002000L);
        assertFalse(html.contains("<script>"));
        assertFalse(html.contains("<img"));
        assertFalse(html.contains("https://evil"));
        assertTrue(html.contains("hxxps[://]evil[.]top"));
        assertTrue(html.contains("2023-11-14 22:13:20 UTC"));
        assertTrue(html.contains("ab12"));
        assertTrue(html.contains("SOC &amp; Co"));
        assertEquals(html.split("<table>").length, html.split("</table>").length);
        assertTrue(html.contains("Связи с другими делами"));
    }

    @Test
    public void evidenceZipHasCorrectManifest() throws Exception {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        final EvidenceZip zip = new EvidenceZip(out);
        assertEquals("media/a.txt", zip.add("media/a.txt", "hello".getBytes()));
        assertEquals("media/2_a.txt", zip.add("media/a.txt", "other".getBytes()));
        final String hash = zip.finish();
        final java.util.Map<String, String> files = new java.util.HashMap<>();
        try (java.util.zip.ZipInputStream in = new java.util.zip.ZipInputStream(new ByteArrayInputStream(out.toByteArray()))) {
            for (java.util.zip.ZipEntry e; (e = in.getNextEntry()) != null; ) {
                final ByteArrayOutputStream data = new ByteArrayOutputStream();
                for (int b; (b = in.read()) >= 0; ) {
                    data.write(b);
                }
                files.put(e.getName(), data.toString("UTF-8"));
            }
        }
        assertTrue(files.get("manifest.txt").startsWith("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824  media/a.txt\n"));
        assertEquals(hash + "  manifest.txt\n", files.get("manifest.sha256"));
        assertEquals(4, files.size());
        assertFalse(EvidenceZip.safeName("../../etc/passwd").contains("/"));
        assertFalse(EvidenceZip.safeName("../../etc/passwd").contains(".."));
        assertEquals("file", EvidenceZip.safeName(""));
    }

    @Test
    public void chatLinesAreValid() throws Exception {
        final Case.Item item = message(7, 1700000000000L, "a\nb \"c\" </pre><b>");
        final String line = ChatExport.jsonLine(item, "phone");
        assertFalse(line.contains("\n"));
        assertEquals(item.text, new org.json.JSONObject(line).getString("text"));
        assertFalse(ChatExport.htmlEntry(item).contains("</pre><b>"));
    }

    @Test
    public void indicatorsAreFoundAsWholeWords() {
        final List<String> needles = IocActions.needles(IocExtractor.extract("evil.top 1.2.3.4"));
        assertEquals("evil.top", IocActions.find("go hxxp://EVIL[.]top/x", needles));
        assertEquals("evil.top", IocActions.find("a.evil.top.", needles));
        assertEquals("1.2.3.4", IocActions.find("ip 1.2.3.4:80", needles));
        assertNull(IocActions.find("11.2.3.4 1.2.3.45 1.2.3.4.5 notevil.top evil.top.uz my-evil.top", needles));
    }
}

/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;

import org.telegram.messenger.ApplicationLoader;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

// What is inside of an APK: addresses and tokens from the code, the
// signer, and the difference between two versions.
final class ApkInspector {

    static final class Info {
        String fileName = "";
        String packageName = "";
        String version = "";
        String signer = "";      // SHA-256 of the certificate.
        String signerName = "";
        String signedFrom = "";
        long size;
        int dexFiles;
        final Set<String> permissions = new TreeSet<>();
        final Set<String> urls = new TreeSet<>();
        final Set<String> botTokens = new TreeSet<>();
        final Set<String> behaviour = new TreeSet<>();
        final Set<String> libraries = new TreeSet<>();
        boolean partial;
    }

    private static final long MAX_DEX = 64L * 1024 * 1024;
    private static final Pattern URL = Pattern.compile("(?i)\\b(?:https?|wss?|ftp|tcp)://[^\\s<>\"'`\\\\]{4,300}");
    private static final Pattern TOKEN = Pattern.compile("(?<!\\d)\\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])");

    // Found in almost every app.
    private static final String[] COMMON_HOSTS = {
        "schemas.android.com", "www.w3.org", "ns.adobe.com", "schemas.xmlsoap.org", "xmlpull.org", "apache.org", "www.apache.org", "developer.android.com", "developers.google.com",
        "goo.gl", "g.co", "issuetracker.google.com", "firebase.google.com", "support.google.com", "play.google.com", "www.googleapis.com", "googleads.g.doubleclick.net",
        "app-measurement.com", "firebaseinstallations.googleapis.com", "pagead2.googlesyndication.com", "www.google.com", "plus.google.com", "accounts.google.com",
        "youtrack.jetbrains.com", "kotlinlang.org", "github.com", "docs.oracle.com", "www.example.com", "example.com", "localhost", "console.firebase.google.com", "maps.google.com", "java.sun.com",
        "xml.org", "javax.xml.XMLConstants", "www.slf4j.org", "bugs.chromium.org", "crbug.com", "square.github.io", "imasdk.googleapis.com", "csi.gstatic.com", "fundingchoicesmessages.google.com",
    };

    // Strings in the code which show what the app can do.
    private static final String[][] BEHAVIOUR = {
        { "Ldalvik/system/DexClassLoader;", "загружает код во время работы (DexClassLoader)" },
        { "Ldalvik/system/InMemoryDexClassLoader;", "загружает код из памяти" },
        { "sendTextMessage", "отправляет SMS" },
        { "android.provider.Telephony.SMS_RECEIVED", "перехватывает входящие SMS" },
        { "content://sms", "читает SMS" },
        { "content://sms/inbox", "читает SMS" },
        { "performGlobalAction", "управляет телефоном через спец. возможности" },
        { "dispatchGesture", "нажимает на экран вместо пользователя" },
        { "Landroid/media/projection/MediaProjection;", "записывает экран" },
        { "Landroid/app/admin/DevicePolicyManager;", "может стать администратором устройства" },
        { "requestIgnoreBatteryOptimizations", "работает в фоне без ограничений" },
        { "android.settings.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS", "работает в фоне без ограничений" },
        { "setComponentEnabledSetting", "может скрыть свой значок" },
        { "/system/xbin/su", "ищет root-доступ" },
        { "stratum+tcp://", "майнит криптовалюту" },
    };

    private ApkInspector() {
    }

    interface Strings {
        void on(String value);
    }

    // Every string constant of a DEX file.
    static void dexStrings(byte[] dex, Strings out) {
        if (dex.length < 0x70 || dex[0] != 'd' || dex[1] != 'e' || dex[2] != 'x') {
            return;
        }
        final ByteBuffer b = ByteBuffer.wrap(dex).order(ByteOrder.LITTLE_ENDIAN);
        final int count = b.getInt(0x38);
        final int table = b.getInt(0x3C);
        for (int i = 0; i < count && table > 0 && (long) table + 4L * i + 4 <= dex.length; ++i) {
            int at = b.getInt(table + 4 * i);
            if (at < 0 || at >= dex.length) {
                continue;
            }
            int shift = 0;
            while (at < dex.length && dex[at] < 0 && shift++ < 5) { // Length in UTF-16 units, not needed.
                ++at;
            }
            int end = ++at;
            while (end < dex.length && dex[end] != 0) {
                ++end;
            }
            if (at < end && end - at < 20000) {
                out.on(new String(dex, at, end - at, StandardCharsets.UTF_8));
            }
        }
    }

    static byte[] read(InputStream in, long limit) throws java.io.IOException {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        final byte[] buffer = new byte[65536];
        int n;
        while (out.size() < limit && (n = in.read(buffer, 0, (int) Math.min(buffer.length, limit - out.size()))) > 0) {
            out.write(buffer, 0, n);
        }
        return out.toByteArray();
    }

    private static void collect(String value, Info info) {
        if (value.indexOf("://") > 0) {
            final Matcher m = URL.matcher(value);
            while (m.find() && info.urls.size() < 2000) {
                final String url = m.group().replaceAll("[.,;:!?)\\]}]+$", "");
                final String host = UrlAnalyzer.hostOf(url);
                boolean common = host.indexOf('.') < 0;
                for (String known : COMMON_HOSTS) {
                    common |= host.equals(known);
                }
                if (!common) {
                    info.urls.add(url);
                }
            }
        }
        if (value.indexOf(':') > 0) {
            final Matcher m = TOKEN.matcher(value);
            if (m.find()) {
                info.botTokens.add(m.group());
            }
        }
        for (String[] rule : BEHAVIOUR) {
            if (value.equals(rule[0]) || rule[0].contains("://") && value.startsWith(rule[0])) {
                info.behaviour.add(rule[1]);
            }
        }
    }

    static Info inspect(File file, String name) throws Exception {
        final Info info = new Info();
        info.fileName = name;
        info.size = file.length();
        long left = MAX_DEX;
        try (ZipFile zip = new ZipFile(file)) {
            final Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                final ZipEntry entry = entries.nextElement();
                final String path = entry.getName();
                if (path.equals("AndroidManifest.xml")) {
                    try (InputStream in = zip.getInputStream(entry)) {
                        for (String s : FileGuard.axmlStrings(read(in, 8 << 20))) {
                            if (s.matches("[\\w.]*\\.permission\\.[A-Z_0-9]+")) {
                                info.permissions.add(s.replace("android.permission.", ""));
                            }
                        }
                    }
                } else if (path.endsWith(".so")) {
                    info.libraries.add(path.substring(path.lastIndexOf('/') + 1));
                } else if (path.endsWith(".dex") || path.startsWith("assets/") && path.matches("(?i).*\\.(js|json|html?|txt|xml|properties|bundle)")) {
                    if (left <= 0) {
                        info.partial = true;
                        continue;
                    }
                    final byte[] data;
                    try (InputStream in = zip.getInputStream(entry)) {
                        data = read(in, left);
                    }
                    left -= data.length;
                    if (path.endsWith(".dex")) {
                        ++info.dexFiles;
                        dexStrings(data, value -> collect(value, info));
                    } else {
                        for (String line : new String(data, StandardCharsets.UTF_8).split("[\\r\\n\"']+")) {
                            collect(line, info);
                        }
                    }
                }
            }
        }
        return info;
    }

    // Name, version and signer, as Android sees them.
    static void addPackageInfo(File file, Info info) {
        try {
            final PackageManager manager = ApplicationLoader.applicationContext.getPackageManager();
            final int flags = Build.VERSION.SDK_INT >= 28 ? PackageManager.GET_SIGNING_CERTIFICATES : PackageManager.GET_SIGNATURES;
            final PackageInfo found = manager.getPackageArchiveInfo(file.getPath(), flags);
            if (found == null) {
                return;
            }
            info.packageName = found.packageName;
            info.version = found.versionName + " (" + found.versionCode + ")";
            final Signature[] signatures = signatures(found);
            if (signatures != null && signatures.length > 0) {
                addCertificate(signatures[0].toByteArray(), info);
            }
        } catch (Throwable ignore) {
        }
    }

    private static Signature[] signatures(PackageInfo info) {
        return Build.VERSION.SDK_INT >= 28 && info.signingInfo != null ? info.signingInfo.getApkContentsSigners() : info.signatures;
    }

    static void addCertificate(byte[] data, Info info) throws Exception {
        info.signer = EvidenceZip.hex(EvidenceZip.sha256().digest(data));
        final X509Certificate certificate = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(data));
        info.signerName = certificate.getSubjectX500Principal().getName();
        info.signedFrom = CaseReport.utc(certificate.getNotBefore().getTime()).substring(0, 10);
    }

    static Finding.Report findings(Info info) {
        final Finding.Report report = new Finding.Report();
        boolean telegram = false;
        int addresses = 0;
        for (String url : info.urls) {
            telegram |= url.contains("api.telegram.org");
            if (UrlAnalyzer.hostOf(url).matches("[\\d.]+") && !UrlAnalyzer.isPrivateIp(UrlAnalyzer.hostOf(url))) {
                ++addresses;
            }
        }
        if (!info.botTokens.isEmpty()) {
            report.add(Finding.Severity.CRITICAL, "В коде токен Telegram-бота: так вирусы отправляют украденные SMS и файлы.");
        } else if (telegram) {
            report.add(Finding.Severity.HIGH, "Приложение обращается к Telegram Bot API: возможна отправка данных боту.");
        }
        if (addresses > 0) {
            report.add(Finding.Severity.WARNING, "Обращается к серверам по IP-адресу, без домена: " + addresses);
        }
        if (info.signerName.contains("Android Debug")) {
            report.add(Finding.Severity.HIGH, "Подписан отладочным ключом: настоящие разработчики так приложения не выпускают.");
        }
        if (info.behaviour.contains("перехватывает входящие SMS") && info.behaviour.contains("управляет телефоном через спец. возможности")) {
            report.add(Finding.Severity.CRITICAL, "Код перехватывает SMS и управляет экраном: поведение банковского трояна.");
        }
        return report;
    }

    static String describe(Info info) {
        final StringBuilder text = new StringBuilder();
        if (!info.packageName.isEmpty()) {
            text.append("Пакет: ").append(info.packageName).append("\nВерсия: ").append(info.version).append('\n');
        }
        if (!info.signer.isEmpty()) {
            text.append("Подпись: ").append(info.signerName).append(", с ").append(info.signedFrom).append("\nSHA-256 сертификата: ").append(info.signer).append('\n');
        }
        text.append("DEX-файлов: ").append(info.dexFiles).append(info.partial ? " (проверена только часть)" : "").append('\n');
        if (!info.behaviour.isEmpty()) {
            text.append("Код: ").append(Finding.join("; ", info.behaviour)).append('\n');
        }
        for (String token : info.botTokens) {
            text.append("Токен бота: ").append(token).append('\n');
        }
        if (!info.urls.isEmpty()) {
            text.append("Адреса в коде (").append(info.urls.size()).append("):\n");
            int shown = 0;
            for (String url : info.urls) {
                if (++shown > 30) {
                    text.append("…\n");
                    break;
                }
                text.append(LinkGuard.defang(url)).append('\n');
            }
        }
        return text.toString();
    }

    private static String show(String value) {
        return value.contains("://") ? LinkGuard.defang(value) : value;
    }

    private static void difference(StringBuilder text, String title, Set<String> a, Set<String> b) {
        final List<String> added = new ArrayList<>(b);
        added.removeAll(a);
        final List<String> removed = new ArrayList<>(a);
        removed.removeAll(b);
        if (added.isEmpty() && removed.isEmpty()) {
            return;
        }
        text.append('\n').append(title).append(":\n");
        for (int i = 0; i < Math.min(30, added.size()); ++i) {
            text.append("+ ").append(show(added.get(i))).append('\n');
        }
        for (int i = 0; i < Math.min(30, removed.size()); ++i) {
            text.append("− ").append(show(removed.get(i))).append('\n');
        }
        if (added.size() > 30 || removed.size() > 30) {
            text.append("… всего добавлено ").append(added.size()).append(", убрано ").append(removed.size()).append('\n');
        }
    }

    static String compare(Info a, Info b) {
        final StringBuilder text = new StringBuilder();
        text.append("1: ").append(a.fileName).append("\n2: ").append(b.fileName).append("\n\n");
        text.append(a.packageName.equals(b.packageName) ? "✅ Пакет одинаковый: " + a.packageName : "⚠️ Разные пакеты: " + a.packageName + " → " + b.packageName).append('\n');
        if (a.signer.isEmpty() || b.signer.isEmpty()) {
            text.append("❔ Подпись прочитать не удалось\n");
        } else if (a.signer.equals(b.signer)) {
            text.append("✅ Подписаны одним ключом\n");
        } else {
            text.append("🔴 РАЗНЫЕ ПОДПИСИ: выпустили разные люди. Если пакет одинаковый, один из файлов — подделка.\n1: ")
                .append(a.signerName).append(' ').append(a.signer).append("\n2: ").append(b.signerName).append(' ').append(b.signer).append('\n');
        }
        text.append("Версия: ").append(a.version).append(" → ").append(b.version).append('\n');
        text.append("Размер: ").append(a.size).append(" → ").append(b.size).append(" байт\n");
        final int before = text.length();
        difference(text, "Разрешения", a.permissions, b.permissions);
        difference(text, "Возможности кода", a.behaviour, b.behaviour);
        difference(text, "Токены ботов", a.botTokens, b.botTokens);
        difference(text, "Адреса", a.urls, b.urls);
        difference(text, "Библиотеки", a.libraries, b.libraries);
        if (text.length() == before) {
            text.append("\nРазрешения, адреса и библиотеки совпадают.\n");
        }
        return text.toString().trim();
    }
}

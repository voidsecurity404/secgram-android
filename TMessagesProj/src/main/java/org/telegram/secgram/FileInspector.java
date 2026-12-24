/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import android.app.Activity;

import org.telegram.messenger.AndroidUtilities;
import org.telegram.messenger.FileLog;
import org.telegram.ui.ActionBar.AlertDialog;

import java.io.File;
import java.util.List;

// Everything SecGram can say about one file, without opening it.
final class FileInspector {

    static final class Result {
        final Finding.Report report = new Finding.Report();
        String text = "";
        String iocText = ""; // Where indicators are looked for.
        ApkInspector.Info apk;
    }

    private static final long MAX_SIZE = 64L * 1024 * 1024;

    // The APK chosen for a comparison.
    private static ApkInspector.Info remembered;

    private FileInspector() {
    }

    static void forget() {
        remembered = null;
    }

    private static boolean isImage(byte[] head) {
        return (head[0] & 255) == 0xFF && (head[1] & 255) == 0xD8 || (head[0] & 255) == 0x89 && head[1] == 'P'
            || head[0] == 'R' && head[1] == 'I' && head[2] == 'F' && head[3] == 'F' || head[0] == 'G' && head[1] == 'I' && head[2] == 'F';
    }

    // deep: also the code of apps, which takes seconds.
    static Result inspect(File file, String name, boolean deep) {
        final Result result = new Result();
        final byte[] head = file == null || !file.exists() ? null : FileGuard.readHead(file);
        if (head == null) {
            result.text = file == null || !file.exists() ? "Файл ещё не загружен: загрузите его, чтобы проверить содержимое (QR, вложения, YARA).\n" : "";
            return result;
        }
        final StringBuilder text = new StringBuilder();
        final StringBuilder iocs = new StringBuilder();
        boolean known = false;
        try {
            if (isImage(head)) {
                for (String content : QrCheck.decode(file)) {
                    known = true;
                    text.append("QR-код: ").append(content.contains("://") ? LinkGuard.defang(content) : content).append('\n');
                    iocs.append(content).append('\n');
                    result.report.findings.addAll(QrCheck.analyze(content).findings);
                }
            } else if (file.length() <= 32L * 1024 * 1024 && MailAnalyzer.looksLikeMail(name, readStart(file))) {
                known = true;
                final MailAnalyzer.Letter letter = MailAnalyzer.analyze(SecGramUtils.readFully(file));
                text.append(letter.text);
                iocs.append(letter.body).append('\n');
                for (String received : letter.all("Received")) {
                    iocs.append(received).append('\n');
                }
                result.report.findings.addAll(letter.report.findings);
                for (MailAnalyzer.Part part : letter.parts) {
                    if (!part.name.isEmpty()) {
                        for (Yara.Match match : YaraRules.scan(part.data)) {
                            result.report.add(Finding.Severity.HIGH, part.name + ": " + YaraRules.describe(match));
                        }
                    }
                }
            } else if (FileGuard.isContainer(head)) {
                known = true;
                if (file.length() <= MAX_SIZE) {
                    final ContainerAnalyzer.Result container = ContainerAnalyzer.analyze(SecGramUtils.readFully(file));
                    result.report.findings.addAll(container.findings);
                    if (!container.summary.isEmpty()) {
                        text.append(container.summary.length() > 1200 ? container.summary.substring(0, 1200) + "…" : container.summary).append('\n');
                    }
                }
                if (deep && head[0] == 'P') {
                    final StringBuilder permissions = new StringBuilder();
                    final Finding.Report manifest = FileGuard.analyzeApk(file, permissions);
                    if (permissions.length() > 0) {
                        result.apk = ApkInspector.inspect(file, name);
                        ApkInspector.addPackageInfo(file, result.apk);
                        result.report.findings.addAll(manifest.findings);
                        result.report.findings.addAll(ApkInspector.findings(result.apk).findings);
                        text.append(permissions).append('\n').append(ApkInspector.describe(result.apk));
                        iocs.append(Finding.join("\n", result.apk.urls)).append('\n');
                    }
                }
            }
        } catch (Throwable e) {
            FileLog.e(e);
            known = true;
            result.report.add(Finding.Severity.NOTICE, "Содержимое файла не удалось проверить полностью.");
        }
        try {
            for (Yara.Match match : YaraRules.scan(file)) {
                known = true;
                result.report.add(Finding.Severity.HIGH, YaraRules.describe(match));
            }
        } catch (Throwable e) {
            known = true;
            result.report.add(Finding.Severity.NOTICE, "YARA: " + e.getMessage());
        }
        if (known || deep) {
            final StringBuilder all = new StringBuilder();
            for (Finding finding : result.report.findings) {
                all.append(finding.severity.mark).append(' ').append(finding.text).append('\n');
            }
            result.text = all.append(text).toString();
        }
        result.iocText = iocs.toString();
        return result;
    }

    private static byte[] readStart(File file) throws Exception {
        try (java.io.InputStream in = new java.io.FileInputStream(file)) {
            return ApkInspector.read(in, 8000);
        }
    }

    static void show(Activity activity, int account, File file, String name) {
        final AlertDialog progress = new AlertDialog(activity, AlertDialog.ALERT_TYPE_SPINNER);
        progress.setCanCancel(true);
        progress.show();
        SecGramUtils.work().postRunnable(() -> {
            final Result result = inspect(file, name, true);
            for (Finding finding : FileGuard.analyzeName(name).findings) {
                result.report.findings.add(finding);
                result.text = finding.severity.mark + " " + finding.text + "\n" + result.text;
            }
            final String[] hashes = SecGramTools.fileHashes(file);
            final List<IocExtractor.Ioc> iocs = IocExtractor.extract(result.iocText);
            final String text = "Файл: " + name + "\nРазмер: " + file.length() + " байт\nSHA-256: " + (hashes == null ? "?" : hashes[0]) + "\n\n" + result.report.verdict() + "\n" + result.text;
            AndroidUtilities.runOnUIThread(() -> {
                try {
                    progress.dismiss();
                } catch (Exception ignore) {
                }
                if (!AndroidUtilities.isSafeToShow(activity)) {
                    return;
                }
                new WorkDialog(activity)
                    .setTitle(result.report.max().mark + " Анализ файла")
                    .setMessage(text.length() > 20000 ? text.substring(0, 20000) + "…" : text)
                    .setPositiveButton("Закрыть", null)
                    .setNegativeButton("Копировать", (d, w) -> AndroidUtilities.addToClipboard(text))
                    .setNeutralButton("Ещё…", (d, w) -> more(activity, account, name, result, iocs, text))
                    .show();
            });
        });
    }

    private static void more(Activity activity, int account, String name, Result result, List<IocExtractor.Ioc> iocs, String text) {
        final java.util.ArrayList<CharSequence> items = new java.util.ArrayList<>();
        final java.util.ArrayList<Runnable> actions = new java.util.ArrayList<>();
        if (!PanicPin.hidden()) {
            items.add("📁 Результат в дело");
            actions.add(() -> ThreatIntel.addToCase(activity, "Анализ файла " + name, text));
        }
        if (!iocs.isEmpty()) {
            items.add("🔎 Индикаторы (" + iocs.size() + ")…");
            actions.add(() -> IocActions.show(activity, account, iocs));
        }
        final ApkInspector.Info apk = result.apk;
        if (apk != null) {
            final ApkInspector.Info other = remembered;
            if (other != null && other != apk) {
                items.add("⚖️ Сравнить с «" + other.fileName + "»");
                actions.add(() -> SecGramUtils.showText(activity, "Сравнение APK", ApkInspector.compare(other, apk)));
            }
            items.add("⚖️ Запомнить этот APK для сравнения");
            actions.add(() -> {
                remembered = apk;
                SecGramUtils.toast("Теперь откройте анализ второго APK и выберите «Сравнить»");
            });
        }
        if (items.isEmpty()) {
            SecGramUtils.toast("Больше действий для этого файла нет");
            return;
        }
        new WorkDialog(activity)
            .setTitle("Файл")
            .setItems(items.toArray(new CharSequence[0]), (d, which) -> actions.get(which).run())
            .setNegativeButton("Отмена", null)
            .show();
    }
}

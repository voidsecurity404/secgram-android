/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import android.graphics.Bitmap;
import android.graphics.BitmapFactory;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.LuminanceSource;
import com.google.zxing.NotFoundException;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.Result;
import com.google.zxing.common.GlobalHistogramBinarizer;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.multi.qrcode.QRCodeMultiReader;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

// QR codes in pictures: shows where they lead without opening anything.
final class QrCheck {

    private QrCheck() {
    }

    static List<String> decode(int[] pixels, int width, int height) {
        final Map<DecodeHintType, Object> hints = new EnumMap<>(DecodeHintType.class);
        hints.put(DecodeHintType.TRY_HARDER, true);
        hints.put(DecodeHintType.POSSIBLE_FORMATS, Collections.singletonList(BarcodeFormat.QR_CODE));
        final List<String> result = new ArrayList<>();
        final LuminanceSource source = new RGBLuminanceSource(width, height, pixels);
        for (LuminanceSource variant : new LuminanceSource[] { source, source.invert() }) {
            for (int i = 0; i < 2 && result.isEmpty(); ++i) {
                try {
                    for (Result found : new QRCodeMultiReader().decodeMultiple(new BinaryBitmap(i == 0 ? new HybridBinarizer(variant) : new GlobalHistogramBinarizer(variant)), hints)) {
                        if (found.getText() != null && !result.contains(found.getText())) {
                            result.add(found.getText());
                        }
                    }
                } catch (NotFoundException | RuntimeException ignore) {
                }
            }
        }
        return result;
    }

    static List<String> decode(File file) {
        final BitmapFactory.Options options = new BitmapFactory.Options();
        options.inJustDecodeBounds = true;
        BitmapFactory.decodeFile(file.getPath(), options);
        if (options.outWidth <= 0 || options.outHeight <= 0) {
            return new ArrayList<>();
        }
        options.inJustDecodeBounds = false;
        options.inSampleSize = 1;
        while (Math.max(options.outWidth, options.outHeight) / options.inSampleSize > 2000) {
            options.inSampleSize *= 2;
        }
        final Bitmap bitmap = BitmapFactory.decodeFile(file.getPath(), options);
        if (bitmap == null) {
            return new ArrayList<>();
        }
        final int width = bitmap.getWidth();
        final int height = bitmap.getHeight();
        final int[] pixels = new int[width * height];
        bitmap.getPixels(pixels, 0, width, 0, 0, width, height);
        bitmap.recycle();
        return decode(pixels, width, height);
    }

    static Finding.Report analyze(String content) {
        final Finding.Report report = new Finding.Report();
        final String lower = content.trim().toLowerCase(Locale.ROOT);
        if (lower.startsWith("tg://login") || lower.matches("(?s)https?://(?:t|telegram)\\.(?:me|dog)/login\\b.*")) {
            report.add(Finding.Severity.CRITICAL, "Это QR-код ВХОДА в Telegram. Если отсканировать его в «Устройства → Подключить», чужой человек получит полный доступ к вашему аккаунту.");
        } else if (lower.startsWith("sgnl://linkdevice") || lower.startsWith("2@")) {
            report.add(Finding.Severity.CRITICAL, "Это QR-код привязки устройства другого мессенджера: сканирование отдаст доступ к переписке.");
        } else if (lower.startsWith("wifi:")) {
            report.add(Finding.Severity.NOTICE, "Подключение к Wi-Fi" + (lower.contains("t:nopass") || !lower.contains("p:") ? " БЕЗ пароля: трафик в такой сети виден всем." : "."));
        } else if (lower.startsWith("smsto:") || lower.startsWith("sms:")) {
            report.add(Finding.Severity.WARNING, "Готовое SMS: может быть платным.");
        } else if (lower.startsWith("tel:")) {
            report.add(Finding.Severity.NOTICE, "Телефонный звонок.");
        } else if (lower.startsWith("bitcoin:") || lower.startsWith("ethereum:") || lower.startsWith("ton:")) {
            report.add(Finding.Severity.WARNING, "Перевод криптовалюты: отменить его нельзя.");
        } else if (lower.matches("(?s)[a-z][a-z0-9+.-]*://.*") || lower.startsWith("www.") || lower.matches("[\\w-]+(?:\\.[\\w-]+)+(?:/\\S*)?")) {
            report.findings.addAll(UrlAnalyzer.analyze(content.trim()).findings);
        }
        return report;
    }
}

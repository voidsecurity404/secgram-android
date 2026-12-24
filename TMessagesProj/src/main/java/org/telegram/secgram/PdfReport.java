/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.pdf.PdfDocument;
import android.text.Layout;
import android.text.StaticLayout;
import android.text.TextPaint;

import java.io.OutputStream;
import java.util.List;
import java.util.Map;

// A4 pages drawn by Android itself: works offline, the text is selectable.
final class PdfReport implements CaseReport.Out {

    private static final int WIDTH = 595;
    private static final int HEIGHT = 842;
    private static final int MARGIN = 42;

    private final PdfDocument document = new PdfDocument();
    private PdfDocument.Page page;
    private int pages;
    private float y;

    private PdfReport() {
    }

    static void write(Case c, Map<String, List<String>> shared, String author, long now, OutputStream out) throws java.io.IOException {
        final PdfReport report = new PdfReport();
        try {
            CaseReport.write(c, shared, author, now, report);
            report.finishPage();
            report.document.writeTo(out);
        } finally {
            report.document.close();
        }
    }

    private static TextPaint paint(float size, int color, Typeface face) {
        final TextPaint paint = new TextPaint(TextPaint.ANTI_ALIAS_FLAG);
        paint.setTextSize(size);
        paint.setColor(color);
        paint.setTypeface(face);
        return paint;
    }

    private void finishPage() {
        if (page != null) {
            page.getCanvas().drawText(String.valueOf(pages), WIDTH - MARGIN - 10, HEIGHT - 20, paint(9, Color.GRAY, Typeface.DEFAULT));
            document.finishPage(page);
            page = null;
        }
    }

    private void need(float height) {
        if (page == null || y + height > HEIGHT - MARGIN) {
            finishPage();
            page = document.startPage(new PdfDocument.PageInfo.Builder(WIDTH, HEIGHT, ++pages).create());
            y = MARGIN;
        }
    }

    // Long texts continue on the next page line by line.
    private void text(String text, TextPaint paint, float after) {
        final StaticLayout layout = new StaticLayout(text, paint, WIDTH - 2 * MARGIN, Layout.Alignment.ALIGN_NORMAL, 1.15f, 0, false);
        for (int line = 0; line < layout.getLineCount(); ++line) {
            final int top = layout.getLineTop(line);
            final int bottom = layout.getLineBottom(line);
            need(bottom - top);
            final Canvas canvas = page.getCanvas();
            canvas.save();
            canvas.translate(MARGIN, y - top);
            canvas.clipRect(-1, top, WIDTH, bottom);
            layout.draw(canvas);
            canvas.restore();
            y += bottom - top;
        }
        y += after;
    }

    @Override
    public void title(String text) {
        text(text, paint(20, Color.BLACK, Typeface.DEFAULT_BOLD), 10);
    }

    @Override
    public void section(String text) {
        y += 12;
        if (page != null) {
            need(50); // A heading never stays alone at the bottom.
        }
        text(text, paint(14, 0xff2b62b0, Typeface.DEFAULT_BOLD), 6);
    }

    @Override
    public void line(String name, String value) {
        text(name + ": " + value, paint(11, Color.BLACK, Typeface.DEFAULT), 2);
    }

    @Override
    public void row(String first, String second) {
        text(first + ": " + second, paint(10, Color.BLACK, Typeface.DEFAULT), 3);
    }

    @Override
    public void entry(String time, String head, String body) {
        text(time, paint(9, Color.GRAY, Typeface.DEFAULT), 0);
        text(head, paint(11, Color.BLACK, Typeface.DEFAULT_BOLD), 1);
        text(body, paint(10, Color.BLACK, Typeface.MONOSPACE), 10);
    }
}

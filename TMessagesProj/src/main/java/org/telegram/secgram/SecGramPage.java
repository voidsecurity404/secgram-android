/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import android.app.Activity;
import android.content.Context;
import android.view.View;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;

import org.telegram.messenger.AndroidUtilities;
import org.telegram.messenger.FileLog;
import org.telegram.messenger.R;
import org.telegram.ui.ActionBar.ActionBar;
import org.telegram.ui.ActionBar.BaseFragment;
import org.telegram.ui.ActionBar.Theme;
import org.telegram.ui.Cells.HeaderCell;
import org.telegram.ui.Cells.TextDetailSettingsCell;
import org.telegram.ui.Cells.TextInfoPrivacyCell;
import org.telegram.ui.Cells.TextSettingsCell;
import org.telegram.ui.LaunchActivity;

import java.util.ArrayList;
import java.util.List;

// A full screen with rows. load() runs in the background, build() shows it.
abstract class SecGramPage<T> extends BaseFragment {

    private final String title;
    private LinearLayout rows;
    private boolean destroyed;
    private int generation;

    SecGramPage(String title) {
        this.title = title;
    }

    abstract T load() throws Exception;

    abstract void build(T data);

    private static final List<SecGramPage<?>> opened = new ArrayList<>();

    static boolean open(SecGramPage<?> page) {
        final BaseFragment last = LaunchActivity.getSafeLastFragment();
        return last != null && last.presentFragment(page);
    }

    // Used by the emergency PIN: no work data stays on the screen.
    static void closeAll() {
        for (SecGramPage<?> page : new ArrayList<>(opened)) {
            try {
                page.removeSelfFromStack(true);
            } catch (Exception e) {
                FileLog.e(e);
            }
        }
    }

    @Override
    public boolean onFragmentCreate() {
        opened.add(this);
        return super.onFragmentCreate();
    }

    @Override
    public View createView(Context context) {
        actionBar.setBackButtonImage(R.drawable.ic_ab_back);
        actionBar.setAllowOverlayTitle(true);
        actionBar.setTitle(title);
        actionBar.setActionBarMenuOnItemClick(new ActionBar.ActionBarMenuOnItemClick() {
            @Override
            public void onItemClick(int id) {
                if (id == -1) {
                    finishFragment();
                }
            }
        });
        rows = new LinearLayout(context);
        rows.setOrientation(LinearLayout.VERTICAL);
        final ScrollView scroll = new ScrollView(context);
        scroll.setBackgroundColor(Theme.getColor(Theme.key_windowBackgroundGray));
        scroll.addView(rows, new FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT));
        return fragmentView = scroll;
    }

    @Override
    public void onResume() {
        super.onResume();
        reload();
    }

    @Override
    public void onFragmentDestroy() {
        destroyed = true;
        opened.remove(this);
        super.onFragmentDestroy();
    }

    void reload() {
        final int current = ++generation;
        SecGramUtils.work().postRunnable(() -> {
            T data = null;
            Throwable error = null;
            try {
                data = load();
            } catch (Throwable e) {
                FileLog.e(e);
                error = e;
            }
            final T result = data;
            final Throwable failure = error;
            AndroidUtilities.runOnUIThread(() -> {
                if (destroyed || rows == null || current != generation || getParentActivity() == null) {
                    return;
                }
                rows.removeAllViews();
                if (failure != null) {
                    info("Не удалось открыть: " + failure.getMessage() + "\nДанные не изменены.");
                } else {
                    build(result);
                }
            });
        });
    }

    // Changes data in the background, then shows the result.
    void change(Action action) {
        SecGramUtils.work().postRunnable(() -> {
            try {
                action.run();
            } catch (Throwable e) {
                FileLog.e(e);
                SecGramUtils.toast("Ошибка: " + e.getMessage());
            }
            AndroidUtilities.runOnUIThread(this::reload);
        });
    }

    interface Action {
        void run() throws Exception;
    }

    Activity activity() {
        return getParentActivity();
    }

    private void add(View view) {
        rows.addView(view, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
    }

    void header(String text) {
        final HeaderCell cell = new HeaderCell(rows.getContext());
        cell.setText(text);
        cell.setBackgroundColor(Theme.getColor(Theme.key_windowBackgroundWhite));
        add(cell);
    }

    void info(String text) {
        final TextInfoPrivacyCell cell = new TextInfoPrivacyCell(rows.getContext());
        cell.setText(text);
        add(cell);
    }

    void button(String text, String value, Runnable click) {
        final TextSettingsCell cell = new TextSettingsCell(rows.getContext());
        if (value == null) {
            cell.setText(text, true);
        } else {
            cell.setTextAndValue(text, value, true);
        }
        cell.setBackground(Theme.createSelectorWithBackgroundDrawable(Theme.getColor(Theme.key_windowBackgroundWhite), Theme.getColor(Theme.key_listSelector)));
        cell.setOnClickListener(v -> click.run());
        add(cell);
    }

    void row(String head, String detail, Runnable click) {
        final TextDetailSettingsCell cell = new TextDetailSettingsCell(rows.getContext());
        cell.setMultilineDetail(true);
        cell.setTextAndValue(head, detail, true);
        cell.setBackground(Theme.createSelectorWithBackgroundDrawable(Theme.getColor(Theme.key_windowBackgroundWhite), Theme.getColor(Theme.key_listSelector)));
        if (click != null) {
            cell.setOnClickListener(v -> click.run());
        }
        add(cell);
    }
}

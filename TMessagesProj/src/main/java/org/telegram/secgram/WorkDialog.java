/*
 * This file is part of SecGram for Android.
 * It is licensed under GNU GPL v. 2 or later.
 */
package org.telegram.secgram;

import android.content.Context;

import org.telegram.messenger.SharedConfig;
import org.telegram.ui.ActionBar.AlertDialog;

import java.lang.ref.WeakReference;
import java.util.ArrayList;
import java.util.List;

// Dialogs with work data: all of them are closed by the emergency PIN.
final class WorkDialog extends AlertDialog.Builder {

    private static final List<WeakReference<AlertDialog>> shown = new ArrayList<>();

    WorkDialog(Context context) {
        super(context);
    }

    @Override
    public AlertDialog show() {
        // A slow check may end when the app is already locked.
        if (SharedConfig.appLocked && SharedConfig.passcodeHash.length() > 0) {
            SecGramUtils.toast("SecGram заблокирован: результат не показан");
            return create();
        }
        final AlertDialog result = super.show();
        for (int i = shown.size() - 1; i >= 0; --i) {
            final AlertDialog old = shown.get(i).get();
            if (old == null || !old.isShowing()) {
                shown.remove(i);
            }
        }
        shown.add(new WeakReference<>(result));
        return result;
    }

    static void closeAll() {
        for (WeakReference<AlertDialog> reference : new ArrayList<>(shown)) {
            final AlertDialog dialog = reference.get();
            try {
                if (dialog != null) {
                    dialog.dismiss();
                }
            } catch (Exception ignore) {
            }
        }
        shown.clear();
    }
}

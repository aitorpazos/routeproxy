package app.routeproxy

import android.content.Context
import android.text.InputType
import android.view.ActionMode
import android.view.Menu
import android.view.MenuItem
import android.view.MotionEvent
import android.view.View
import android.view.inputmethod.EditorInfo
import android.view.textclassifier.TextClassifier
import android.widget.EditText

/** Profile text can contain reusable credentials. Keep editing and inbound paste, not export. */
internal class PrivateProfileEditor(context: Context) : EditText(context) {
    init {
        isSaveEnabled = false
        isSaveFromParentEnabled = false
        importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        importantForContentCapture = View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD or
            InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING or EditorInfo.IME_FLAG_NO_EXTRACT_UI or
            EditorInfo.IME_FLAG_NO_FULLSCREEN
        setTextClassifier(TextClassifier.NO_OP)
        customSelectionActionModeCallback = privateActions
        customInsertionActionModeCallback = privateActions
    }

    override fun onTextContextMenuItem(id: Int): Boolean =
        if (allowedAction(id)) super.onTextContextMenuItem(id) else true

    override fun onTouchEvent(event: MotionEvent): Boolean {
        // AOSP's editor may start an outgoing drag on a gesture over a previous selection.
        // Collapse it before the new gesture; users can still select with handles or keys.
        if (event.actionMasked == MotionEvent.ACTION_DOWN && hasSelection()) setSelection(selectionEnd)
        return super.onTouchEvent(event)
    }

    private companion object {
        fun allowedAction(id: Int) = id == android.R.id.selectAll || id == android.R.id.paste ||
            id == android.R.id.pasteAsPlainText

        val privateActions = object : ActionMode.Callback {
            private fun filter(menu: Menu): Boolean {
                var changed = false
                for (i in menu.size() - 1 downTo 0) {
                    val id = menu.getItem(i).itemId
                    if (!allowedAction(id)) {
                        menu.removeItem(id)
                        changed = true
                    }
                }
                return changed
            }

            override fun onCreateActionMode(mode: ActionMode, menu: Menu): Boolean {
                filter(menu)
                return true
            }

            override fun onPrepareActionMode(mode: ActionMode, menu: Menu): Boolean = filter(menu)
            override fun onActionItemClicked(mode: ActionMode, item: MenuItem): Boolean = !allowedAction(item.itemId)
            override fun onDestroyActionMode(mode: ActionMode) = Unit
        }
    }
}

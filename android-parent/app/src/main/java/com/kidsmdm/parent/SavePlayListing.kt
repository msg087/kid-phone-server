package com.kidsmdm.parent

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.widget.Toast

/** Sharing opens a review screen. Only a parent form submission can grant access. */
class SavePlayListing : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pkg = if (intent.action == Intent.ACTION_SEND && intent.type == "text/plain") {
            sharedPlayPackage(intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString().orEmpty())
        } else null
        if (pkg == null) {
            Toast.makeText(this, "Share an app listing from Google Play.", Toast.LENGTH_LONG).show()
        } else {
            startActivity(Intent(this, ConsoleActivity::class.java).putExtra("play_package", pkg))
        }
        finish()
    }
}

package com.kidsmdm.parent

import java.net.URI

/** Extract only a package id; never navigate to the URL supplied by another app. */
internal fun sharedPlayPackage(text: String): String? {
    if (text.length > 8192) return null
    val packageId = Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")
    for (word in text.split(Regex("\\s+"))) {
        val uri = runCatching { URI(word.trim('<', '>', '(', ')', '"')) }.getOrNull() ?: continue
        if (!uri.scheme.equals("https", true) || !uri.host.equals("play.google.com", true) ||
            uri.userInfo != null || uri.port !in listOf(-1, 443) || uri.rawPath != "/store/apps/details"
        ) continue
        val id = uri.rawQuery?.split('&')?.filter { it.startsWith("id=") }?.singleOrNull()?.drop(3) ?: continue
        if (id.length <= 255 && packageId.matches(id)) return id
    }
    return null
}

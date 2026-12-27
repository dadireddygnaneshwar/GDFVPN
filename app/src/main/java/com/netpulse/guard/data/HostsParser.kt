package com.netpulse.guard.data

object HostsParser {
    private val IPV4_REGEX = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")

    fun normalizeDomain(raw: String): String? {
        var s = raw.trim().lowercase()
        if (s.isEmpty()) return null
        while (s.endsWith('.')) s = s.dropLast(1)
        if (s.startsWith("*.")) s = s.drop(2)
        while (s.startsWith('.')) s = s.drop(1)
        if (s.isEmpty() || s.length > 253 || !s.contains('.')) return null
        if (IPV4_REGEX.matches(s)) return null
        if (s == "localhost.localdomain" || s == "ip6-localhost" || s == "broadcasthost" || s == "local") {
            return null
        }
        var labelLen = 0
        for (c in s) {
            val ok = (c in 'a'..'z') || (c in '0'..'9') || c == '-' || c == '_' || c == '.'
            if (!ok) return null
            if (c == '.') {
                if (labelLen == 0 || labelLen > 63) return null
                labelLen = 0
            } else {
                labelLen++
                if (labelLen > 63) return null
            }
        }
        if (labelLen == 0) return null
        return s
    }

    fun parseLine(rawLine: String): String? {
        var line = rawLine.trim()
        if (line.isEmpty()) return null
        if (line[0] == '#' || line[0] == '!' || line[0] == '[' || line[0] == ';') return null
        val commentIdx = line.indexOf('#')
        if (commentIdx >= 0) line = line.substring(0, commentIdx).trim()
        if (line.isEmpty()) return null

        if (line.startsWith("@@")) return null
        if (line.startsWith("||")) {
            var d = line.substring(2)
            val end = d.indexOfAny(charArrayOf('^', '/', '$', '*', '?', ' '))
            if (end >= 0) d = d.substring(0, end)
            return normalizeDomain(d)
        }
        val parts = line.split(Regex("\\s+"))
        if (parts.size >= 2 && (parts[0] == "0.0.0.0" || parts[0] == "127.0.0.1" || parts[0] == "::" || parts[0] == "::1")) {
            return normalizeDomain(parts[1])
        }
        return normalizeDomain(parts[0])
    }

    fun parseIpv4OrIpv6(raw: String): String? {
        val s = raw.trim()
        if (s.isEmpty() || s.length > 45) return null
        if (IPV4_REGEX.matches(s)) {
            val ok = s.split('.').all { it.toIntOrNull()?.let { n -> n in 0..255 } == true }
            return if (ok) s else null
        }
        if (s.contains(':') && s.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }) {
            return s
        }
        return null
    }
}

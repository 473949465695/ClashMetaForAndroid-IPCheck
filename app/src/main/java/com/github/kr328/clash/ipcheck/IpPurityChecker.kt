package com.github.kr328.clash.ipcheck

import android.content.Context
import com.github.kr328.clash.design.model.IpPurityApiSource
import com.github.kr328.clash.design.model.IpPurityResult
import com.github.kr328.clash.design.model.IpPurityRiskItem
import com.github.kr328.clash.design.model.IpTestWebsite
import com.github.kr328.clash.design.model.PurityLevel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.util.Locale
import com.github.kr328.clash.design.R as DesignR

object IpPurityChecker {
    data class ProxyPortInfo(
        val type: Proxy.Type,
        val port: Int,
        val label: String,
    )

    private const val CONNECT_TIMEOUT_MS = 10_000
    private const val READ_TIMEOUT_MS = 12_000
    private const val MAX_REDIRECTS = 4
    private const val USER_AGENT = "ClashMetaForAndroid/IpPurityChecker"

    private val IPV4_REGEX = Regex("""\b(?:\d{1,3}\.){3}\d{1,3}\b""")
    private val IPV6_REGEX = Regex("""\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b""")

    fun builtInApiSources(): List<IpPurityApiSource> = listOf(
        IpPurityApiSource(
            id = "ippure",
            name = "IPPure",
            url = "https://my.ippure.com/v1/info",
            builtIn = true,
        ),
        IpPurityApiSource(
            id = "ipapi_is",
            name = "IPAPI.is",
            url = "https://api.ipapi.is/",
            builtIn = true,
        ),
        IpPurityApiSource(
            id = "ipwhois",
            name = "IPWhois",
            url = "https://ipwho.is/",
            builtIn = true,
        ),
        IpPurityApiSource(
            id = "ipinfo",
            name = "IPinfo",
            url = "https://ipinfo.io/json",
            builtIn = true,
        ),
        IpPurityApiSource(
            id = "ipsb",
            name = "IP.SB",
            url = "https://api.ip.sb/geoip",
            builtIn = true,
        ),
    )

    fun builtInWebsites(context: Context): List<IpTestWebsite> = listOf(
        IpTestWebsite(
            id = "web_ping0",
            name = "Ping0.cc",
            url = "https://ping0.cc/",
            description = context.getString(DesignR.string.ip_purity_web_desc_ping0),
            builtIn = true,
        ),
        IpTestWebsite(
            id = "web_ippure",
            name = "IPPure",
            url = "https://ippure.com/",
            description = context.getString(DesignR.string.ip_purity_web_desc_ippure),
            builtIn = true,
        ),
        IpTestWebsite(
            id = "web_scamalytics",
            name = "Scamalytics",
            url = "https://scamalytics.com/ip/{ip}",
            description = context.getString(DesignR.string.ip_purity_web_desc_scamalytics),
            builtIn = true,
        ),
        IpTestWebsite(
            id = "web_ipapi",
            name = "IPAPI.is",
            url = "https://ipapi.is/",
            description = context.getString(DesignR.string.ip_purity_web_desc_ipapi),
            builtIn = true,
        ),
        IpTestWebsite(
            id = "web_whoer",
            name = "Whoer",
            url = "https://whoer.net/",
            description = context.getString(DesignR.string.ip_purity_web_desc_whoer),
            builtIn = true,
        ),
        IpTestWebsite(
            id = "web_browserleaks",
            name = "BrowserLeaks",
            url = "https://browserleaks.com/ip",
            description = context.getString(DesignR.string.ip_purity_web_desc_browserleaks),
            builtIn = true,
        ),
        IpTestWebsite(
            id = "web_ip111",
            name = "IP111",
            url = "https://ip111.cn/",
            description = context.getString(DesignR.string.ip_purity_web_desc_ip111),
            builtIn = true,
        ),
    )

    fun decodeCustomApis(raw: String): List<IpPurityApiSource> {
        if (raw.isBlank()) return emptyList()
        return runCatching {
            val array = JSONArray(raw)
            buildList {
                for (i in 0 until array.length()) {
                    val obj = array.optJSONObject(i) ?: continue
                    val id = obj.optString("id")
                    val name = obj.optString("name")
                    val url = obj.optString("url")
                    if (id.isBlank() || name.isBlank() || url.isBlank()) continue
                    add(IpPurityApiSource(id = id, name = name, url = url, builtIn = false))
                }
            }
        }.getOrDefault(emptyList())
    }

    fun encodeCustomApis(list: List<IpPurityApiSource>): String {
        val array = JSONArray()
        list.filter { !it.builtIn }.forEach { item ->
            array.put(
                JSONObject().apply {
                    put("id", item.id)
                    put("name", item.name)
                    put("url", item.url)
                }
            )
        }
        return array.toString()
    }

    fun decodeCustomWebsites(raw: String): List<IpTestWebsite> {
        if (raw.isBlank()) return emptyList()
        return runCatching {
            val array = JSONArray(raw)
            buildList {
                for (i in 0 until array.length()) {
                    val obj = array.optJSONObject(i) ?: continue
                    val id = obj.optString("id")
                    val name = obj.optString("name")
                    val url = obj.optString("url")
                    if (id.isBlank() || name.isBlank() || url.isBlank()) continue
                    add(IpTestWebsite(id = id, name = name, url = url, description = "", builtIn = false))
                }
            }
        }.getOrDefault(emptyList())
    }

    fun encodeCustomWebsites(list: List<IpTestWebsite>): String {
        val array = JSONArray()
        list.filter { !it.builtIn }.forEach { item ->
            array.put(
                JSONObject().apply {
                    put("id", item.id)
                    put("name", item.name)
                    put("url", item.url)
                }
            )
        }
        return array.toString()
    }

    fun resolveWebsiteUrl(templateUrl: String, currentIp: String?): String {
        return if (templateUrl.contains("{ip}", ignoreCase = true)) {
            if (!currentIp.isNullOrBlank()) {
                templateUrl.replace("{ip}", currentIp, ignoreCase = true)
            } else {
                templateUrl
                    .replace("/{ip}", "", ignoreCase = true)
                    .replace("{ip}", "", ignoreCase = true)
            }
        } else {
            templateUrl
        }
    }

    fun describeRoute(
        context: Context,
        clashRunning: Boolean,
        enableVpn: Boolean,
        proxyPort: ProxyPortInfo?,
    ): String {
        return when {
            clashRunning && enableVpn -> context.getString(DesignR.string.ip_purity_route_vpn)
            clashRunning && proxyPort != null ->
                context.getString(DesignR.string.ip_purity_route_local_proxy, proxyPort.label)
            clashRunning -> context.getString(DesignR.string.ip_purity_route_direct_no_port)
            else -> context.getString(DesignR.string.ip_purity_route_direct)
        }
    }

    suspend fun check(
        context: Context,
        source: IpPurityApiSource,
        clashRunning: Boolean,
        enableVpn: Boolean,
        proxyPort: ProxyPortInfo?,
    ): IpPurityResult = withContext(Dispatchers.IO) {
        val routeDescription = describeRoute(context, clashRunning, enableVpn, proxyPort)
        val explicitProxy = if (clashRunning && !enableVpn && proxyPort != null) {
            Proxy(proxyPort.type, InetSocketAddress("127.0.0.1", proxyPort.port))
        } else {
            null
        }

        val startMs = System.currentTimeMillis()
        val body = fetchUrl(source.url, explicitProxy)
        val latencyMs = (System.currentTimeMillis() - startMs).coerceAtLeast(1L)

        parseResponse(
            context = context,
            source = source,
            rawBody = body,
            routeDescription = routeDescription,
            latencyMs = latencyMs,
        )
    }

    private fun fetchUrl(urlString: String, proxy: Proxy?): String {
        var currentUrl = urlString
        var redirects = 0

        while (redirects <= MAX_REDIRECTS) {
            val url = URL(currentUrl)
            val connection = (if (proxy != null) {
                url.openConnection(proxy)
            } else {
                url.openConnection()
            }) as HttpURLConnection

            connection.connectTimeout = CONNECT_TIMEOUT_MS
            connection.readTimeout = READ_TIMEOUT_MS
            connection.instanceFollowRedirects = false
            connection.requestMethod = "GET"
            connection.setRequestProperty("User-Agent", USER_AGENT)
            connection.setRequestProperty("Accept", "application/json, text/plain, */*")

            try {
                val code = connection.responseCode
                if (code in 301..308 && code != 304) {
                    val location = connection.getHeaderField("Location")
                        ?: throw IllegalStateException("HTTP $code without Location header")
                    currentUrl = URL(url, location).toString()
                    redirects++
                    continue
                }

                val stream = if (code in 200..299) {
                    connection.inputStream
                } else {
                    connection.errorStream
                }

                val text = stream?.use { input ->
                    BufferedReader(InputStreamReader(input, Charsets.UTF_8)).use { it.readText() }
                }.orEmpty()

                if (code !in 200..299) {
                    val snippet = text.trim().take(160)
                    throw IllegalStateException(
                        if (snippet.isNotBlank()) "HTTP $code: $snippet" else "HTTP $code"
                    )
                }

                return text.trim()
            } finally {
                connection.disconnect()
            }
        }

        throw IllegalStateException("Too many redirects")
    }

    private fun parseResponse(
        context: Context,
        source: IpPurityApiSource,
        rawBody: String,
        routeDescription: String,
        latencyMs: Long,
    ): IpPurityResult {
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
        if (json != null) {
            val prettyJson = runCatching { json.toString(2) }.getOrDefault(rawBody)
            return when (source.id) {
                "ippure" -> parseIpPure(context, source, json, prettyJson, routeDescription, latencyMs)
                "ipapi_is" -> parseIpApiIs(context, source, json, prettyJson, routeDescription, latencyMs)
                "ipwhois" -> parseIpWhois(context, source, json, prettyJson, routeDescription, latencyMs)
                "ipinfo" -> parseIpInfo(context, source, json, prettyJson, routeDescription, latencyMs)
                "ipsb" -> parseIpSb(context, source, json, prettyJson, routeDescription, latencyMs)
                else -> parseGenericJson(context, source, json, prettyJson, routeDescription, latencyMs)
            }
        }

        val detectedIp = IPV4_REGEX.find(rawBody)?.value
            ?: IPV6_REGEX.find(rawBody)?.value
            ?: throw IllegalStateException("Unable to parse IP address from response")

        return IpPurityResult(
            ip = detectedIp,
            location = "",
            asn = "",
            isp = "",
            ipType = "",
            purityScore = null,
            fraudScore = null,
            level = PurityLevel.InfoOnly,
            riskItems = emptyList(),
            sourceName = source.name,
            sourceUrl = source.url,
            routeDescription = routeDescription,
            latencyMs = latencyMs,
            rawResponse = rawBody.take(8_192),
        )
    }

    private fun parseIpPure(
        context: Context,
        source: IpPurityApiSource,
        json: JSONObject,
        prettyJson: String,
        routeDescription: String,
        latencyMs: Long,
    ): IpPurityResult {
        val ip = json.optString("ip").ifBlank { throw IllegalStateException("Missing IP in IPPure response") }
        val location = joinNonBlank(
            json.optString("country"),
            json.optString("region"),
            json.optString("city"),
        )
        val asnNum = json.optString("asn").takeIf { it.isNotBlank() && it != "0" }
        val asn = asnNum?.let { if (it.startsWith("AS", true)) it else "AS$it" }.orEmpty()
        val isp = json.optString("asOrganization")

        val isResidential = json.optBooleanOrNull("isResidential")
        val isBroadcast = json.optBooleanOrNull("isBroadcast")
        val fraudScore = json.optIntOrNull("fraudScore")?.coerceIn(0, 100)
        val purityScore = fraudScore?.let { (100 - it).coerceIn(0, 100) }

        val ipType = when (isResidential) {
            true -> context.getString(DesignR.string.ip_purity_type_residential)
            false -> context.getString(DesignR.string.ip_purity_type_datacenter)
            null -> ""
        }

        val risks = mutableListOf<IpPurityRiskItem>()
        if (isResidential != null) {
            risks += IpPurityRiskItem(
                label = context.getString(DesignR.string.ip_purity_risk_residential),
                value = yesNo(context, isResidential),
                isWarning = !isResidential,
            )
        }
        if (isBroadcast != null) {
            risks += IpPurityRiskItem(
                label = context.getString(DesignR.string.ip_purity_risk_broadcast),
                value = yesNo(context, isBroadcast),
                isWarning = isBroadcast,
            )
        }

        return IpPurityResult(
            ip = ip,
            location = location,
            asn = asn,
            isp = isp,
            ipType = ipType,
            purityScore = purityScore,
            fraudScore = fraudScore,
            level = levelForScore(purityScore),
            riskItems = risks,
            sourceName = source.name,
            sourceUrl = source.url,
            routeDescription = routeDescription,
            latencyMs = latencyMs,
            rawResponse = prettyJson,
        )
    }

    private fun parseIpApiIs(
        context: Context,
        source: IpPurityApiSource,
        json: JSONObject,
        prettyJson: String,
        routeDescription: String,
        latencyMs: Long,
    ): IpPurityResult {
        val ip = json.optString("ip").ifBlank { throw IllegalStateException("Missing IP in IPAPI.is response") }
        val locObj = json.optJSONObject("location")
        val asnObj = json.optJSONObject("asn")
        val companyObj = json.optJSONObject("company")

        val location = joinNonBlank(
            locObj?.optString("country"),
            locObj?.optString("state"),
            locObj?.optString("city"),
        )
        val asnRaw = asnObj?.optString("asn").orEmpty().takeIf { it.isNotBlank() && it != "0" }
        val asn = asnRaw?.let { if (it.startsWith("AS", true)) it else "AS$it" }.orEmpty()
        val isp = companyObj?.optString("name").orEmpty().ifBlank { asnObj?.optString("org").orEmpty() }

        val isDatacenter = json.optBooleanOrNull("is_datacenter")
        val isProxy = json.optBooleanOrNull("is_proxy")
        val isVpn = json.optBooleanOrNull("is_vpn")
        val isTor = json.optBooleanOrNull("is_tor")
        val isAbuser = json.optBooleanOrNull("is_abuser")
        val isMobile = json.optBooleanOrNull("is_mobile")
        val isCrawler = json.optBooleanOrNull("is_crawler")

        val rawType = (companyObj?.optString("type").orEmpty().ifBlank { asnObj?.optString("type").orEmpty() })
            .lowercase(Locale.ROOT)
        val ipType = when {
            isMobile == true -> context.getString(DesignR.string.ip_purity_type_mobile)
            rawType == "hosting" || isDatacenter == true -> context.getString(DesignR.string.ip_purity_type_datacenter)
            rawType == "isp" -> context.getString(DesignR.string.ip_purity_type_isp)
            rawType == "business" -> context.getString(DesignR.string.ip_purity_type_business)
            rawType == "education" -> context.getString(DesignR.string.ip_purity_type_education)
            rawType == "government" -> context.getString(DesignR.string.ip_purity_type_government)
            rawType.isNotBlank() -> rawType
            else -> ""
        }

        val abuserScoreText = companyObj?.optString("abuser_score").orEmpty()
            .ifBlank { asnObj?.optString("abuser_score").orEmpty() }

        var score = 100
        if (isTor == true) score -= 55
        if (isAbuser == true) score -= 35
        if (isProxy == true) score -= 25
        if (isVpn == true) score -= 20
        if (isDatacenter == true) score -= 20
        if (isCrawler == true) score -= 10

        val lowerAbuse = abuserScoreText.lowercase(Locale.ROOT)
        when {
            lowerAbuse.contains("very high") -> score -= 25
            lowerAbuse.contains("high") -> score -= 18
            lowerAbuse.contains("elevated") -> score -= 10
            lowerAbuse.contains("low") && !lowerAbuse.contains("very low") -> score -= 3
        }

        val purityScore = score.coerceIn(0, 100)
        val fraudScore = (100 - purityScore).coerceIn(0, 100)

        val risks = mutableListOf<IpPurityRiskItem>()
        if (isDatacenter != null) {
            risks += IpPurityRiskItem(
                context.getString(DesignR.string.ip_purity_risk_datacenter),
                yesNo(context, isDatacenter),
                isWarning = isDatacenter,
            )
        }
        if (isVpn != null) {
            risks += IpPurityRiskItem(
                context.getString(DesignR.string.ip_purity_risk_vpn),
                yesNo(context, isVpn),
                isWarning = isVpn,
            )
        }
        if (isProxy != null) {
            risks += IpPurityRiskItem(
                context.getString(DesignR.string.ip_purity_risk_proxy),
                yesNo(context, isProxy),
                isWarning = isProxy,
            )
        }
        if (isTor != null) {
            risks += IpPurityRiskItem(
                context.getString(DesignR.string.ip_purity_risk_tor),
                yesNo(context, isTor),
                isWarning = isTor,
            )
        }
        if (isAbuser != null) {
            risks += IpPurityRiskItem(
                context.getString(DesignR.string.ip_purity_risk_abuser),
                yesNo(context, isAbuser),
                isWarning = isAbuser,
            )
        }
        if (isMobile != null) {
            risks += IpPurityRiskItem(
                context.getString(DesignR.string.ip_purity_risk_mobile),
                yesNo(context, isMobile),
                isWarning = false,
            )
        }
        if (isCrawler != null) {
            risks += IpPurityRiskItem(
                context.getString(DesignR.string.ip_purity_risk_crawler),
                yesNo(context, isCrawler),
                isWarning = isCrawler,
            )
        }
        if (abuserScoreText.isNotBlank()) {
            risks += IpPurityRiskItem(
                context.getString(DesignR.string.ip_purity_risk_abuser_score),
                abuserScoreText,
                isWarning = lowerAbuse.contains("high") || lowerAbuse.contains("elevated"),
            )
        }

        return IpPurityResult(
            ip = ip,
            location = location,
            asn = asn,
            isp = isp,
            ipType = ipType,
            purityScore = purityScore,
            fraudScore = fraudScore,
            level = levelForScore(purityScore),
            riskItems = risks,
            sourceName = source.name,
            sourceUrl = source.url,
            routeDescription = routeDescription,
            latencyMs = latencyMs,
            rawResponse = prettyJson,
        )
    }

    private fun parseIpWhois(
        context: Context,
        source: IpPurityApiSource,
        json: JSONObject,
        prettyJson: String,
        routeDescription: String,
        latencyMs: Long,
    ): IpPurityResult {
        if (json.has("success") && !json.optBoolean("success", true)) {
            val msg = json.optString("message").ifBlank { "IPWhois returned success=false" }
            throw IllegalStateException(msg)
        }
        val ip = json.optString("ip").ifBlank { throw IllegalStateException("Missing IP in IPWhois response") }
        val conn = json.optJSONObject("connection")
        val asnRaw = conn?.optString("asn").orEmpty().takeIf { it.isNotBlank() && it != "0" }
        val asn = asnRaw?.let { if (it.startsWith("AS", true)) it else "AS$it" }.orEmpty()
        val isp = conn?.optString("isp").orEmpty().ifBlank { conn?.optString("org").orEmpty() }
        val location = joinNonBlank(
            json.optString("country"),
            json.optString("region"),
            json.optString("city"),
        )

        return IpPurityResult(
            ip = ip,
            location = location,
            asn = asn,
            isp = isp,
            ipType = json.optString("type"),
            purityScore = null,
            fraudScore = null,
            level = PurityLevel.InfoOnly,
            riskItems = emptyList(),
            sourceName = source.name,
            sourceUrl = source.url,
            routeDescription = routeDescription,
            latencyMs = latencyMs,
            rawResponse = prettyJson,
        )
    }

    private fun parseIpInfo(
        context: Context,
        source: IpPurityApiSource,
        json: JSONObject,
        prettyJson: String,
        routeDescription: String,
        latencyMs: Long,
    ): IpPurityResult {
        val ip = json.optString("ip").ifBlank { throw IllegalStateException("Missing IP in IPinfo response") }
        val org = json.optString("org")
        val asn = if (org.startsWith("AS", ignoreCase = true)) org.substringBefore(" ") else ""
        val isp = if (asn.isNotBlank()) org.removePrefix(asn).trim() else org
        val location = joinNonBlank(
            json.optString("country"),
            json.optString("region"),
            json.optString("city"),
        )
        val anycast = json.optBooleanOrNull("anycast")
        val risks = buildList {
            if (anycast != null) {
                add(
                    IpPurityRiskItem(
                        context.getString(DesignR.string.ip_purity_risk_anycast),
                        yesNo(context, anycast),
                        isWarning = anycast,
                    )
                )
            }
        }

        return IpPurityResult(
            ip = ip,
            location = location,
            asn = asn,
            isp = isp,
            ipType = "",
            purityScore = null,
            fraudScore = null,
            level = PurityLevel.InfoOnly,
            riskItems = risks,
            sourceName = source.name,
            sourceUrl = source.url,
            routeDescription = routeDescription,
            latencyMs = latencyMs,
            rawResponse = prettyJson,
        )
    }

    private fun parseIpSb(
        context: Context,
        source: IpPurityApiSource,
        json: JSONObject,
        prettyJson: String,
        routeDescription: String,
        latencyMs: Long,
    ): IpPurityResult {
        val ip = json.optString("ip").ifBlank { throw IllegalStateException("Missing IP in IP.SB response") }
        val asnRaw = json.optString("asn").takeIf { it.isNotBlank() && it != "0" }
        val asn = asnRaw?.let { if (it.startsWith("AS", true)) it else "AS$it" }.orEmpty()
        val isp = json.optString("asn_organization")
            .ifBlank { json.optString("organization") }
            .ifBlank { json.optString("isp") }
        val location = joinNonBlank(
            json.optString("country"),
            json.optString("region"),
            json.optString("city"),
        )

        return IpPurityResult(
            ip = ip,
            location = location,
            asn = asn,
            isp = isp,
            ipType = "",
            purityScore = null,
            fraudScore = null,
            level = PurityLevel.InfoOnly,
            riskItems = emptyList(),
            sourceName = source.name,
            sourceUrl = source.url,
            routeDescription = routeDescription,
            latencyMs = latencyMs,
            rawResponse = prettyJson,
        )
    }

    private fun parseGenericJson(
        context: Context,
        source: IpPurityApiSource,
        json: JSONObject,
        prettyJson: String,
        routeDescription: String,
        latencyMs: Long,
    ): IpPurityResult {
        val locObj = json.optJSONObject("location")
        val connObj = json.optJSONObject("connection")
        val asnObj = json.optJSONObject("asn")
        val companyObj = json.optJSONObject("company")
        val secObj = json.optJSONObject("security") ?: json.optJSONObject("privacy")

        val ip = firstNonBlank(
            json.optString("ip"),
            json.optString("query"),
            json.optString("ipAddress"),
            json.optString("ip_address"),
            IPV4_REGEX.find(prettyJson)?.value,
            IPV6_REGEX.find(prettyJson)?.value,
        ).ifBlank { throw IllegalStateException("No IP field found in JSON response") }

        val location = joinNonBlank(
            firstNonBlank(json.optString("country"), json.optString("country_name"), locObj?.optString("country")),
            firstNonBlank(json.optString("region"), json.optString("regionName"), json.optString("state"), locObj?.optString("state")),
            firstNonBlank(json.optString("city"), locObj?.optString("city")),
        )

        val asnRaw = firstNonBlank(
            asnObj?.optString("asn"),
            connObj?.optString("asn"),
            json.optString("asn"),
            json.optString("as"),
        ).takeIf { it.isNotBlank() && it != "0" }
        val asn = asnRaw?.let { if (it.startsWith("AS", true)) it.substringBefore(" ") else "AS$it" }.orEmpty()

        val isp = firstNonBlank(
            json.optString("asOrganization"),
            companyObj?.optString("name"),
            connObj?.optString("isp"),
            connObj?.optString("org"),
            json.optString("isp"),
            json.optString("org"),
            json.optString("organization"),
            asnObj?.optString("org"),
        )

        val isResidential = json.optBooleanOrNull("isResidential") ?: json.optBooleanOrNull("is_residential")
        val isDatacenter = json.optBooleanOrNull("is_datacenter")
            ?: json.optBooleanOrNull("hosting")
            ?: secObj?.optBooleanOrNull("hosting")
        val isVpn = json.optBooleanOrNull("is_vpn")
            ?: json.optBooleanOrNull("vpn")
            ?: secObj?.optBooleanOrNull("vpn")
        val isProxy = json.optBooleanOrNull("is_proxy")
            ?: json.optBooleanOrNull("proxy")
            ?: secObj?.optBooleanOrNull("proxy")
        val isTor = json.optBooleanOrNull("is_tor")
            ?: json.optBooleanOrNull("tor")
            ?: secObj?.optBooleanOrNull("tor")
        val isAbuser = json.optBooleanOrNull("is_abuser")
            ?: json.optBooleanOrNull("abuser")
        val isBroadcast = json.optBooleanOrNull("isBroadcast")
            ?: json.optBooleanOrNull("is_broadcast")
        val isMobile = json.optBooleanOrNull("is_mobile")
            ?: json.optBooleanOrNull("mobile")

        val explicitFraud = json.optIntOrNull("fraudScore")
            ?: json.optIntOrNull("fraud_score")
            ?: json.optIntOrNull("risk_score")
            ?: json.optIntOrNull("risk")
            ?: secObj?.optIntOrNull("fraud_score")

        val risks = mutableListOf<IpPurityRiskItem>()
        if (isResidential != null) {
            risks += IpPurityRiskItem(context.getString(DesignR.string.ip_purity_risk_residential), yesNo(context, isResidential), !isResidential)
        }
        if (isDatacenter != null) {
            risks += IpPurityRiskItem(context.getString(DesignR.string.ip_purity_risk_datacenter), yesNo(context, isDatacenter), isDatacenter)
        }
        if (isBroadcast != null) {
            risks += IpPurityRiskItem(context.getString(DesignR.string.ip_purity_risk_broadcast), yesNo(context, isBroadcast), isBroadcast)
        }
        if (isVpn != null) {
            risks += IpPurityRiskItem(context.getString(DesignR.string.ip_purity_risk_vpn), yesNo(context, isVpn), isVpn)
        }
        if (isProxy != null) {
            risks += IpPurityRiskItem(context.getString(DesignR.string.ip_purity_risk_proxy), yesNo(context, isProxy), isProxy)
        }
        if (isTor != null) {
            risks += IpPurityRiskItem(context.getString(DesignR.string.ip_purity_risk_tor), yesNo(context, isTor), isTor)
        }
        if (isAbuser != null) {
            risks += IpPurityRiskItem(context.getString(DesignR.string.ip_purity_risk_abuser), yesNo(context, isAbuser), isAbuser)
        }
        if (isMobile != null) {
            risks += IpPurityRiskItem(context.getString(DesignR.string.ip_purity_risk_mobile), yesNo(context, isMobile), false)
        }

        val hasRiskFlags = listOf(isResidential, isDatacenter, isVpn, isProxy, isTor, isAbuser, isBroadcast).any { it != null }
        val purityScore: Int?
        val fraudScore: Int?
        if (explicitFraud != null) {
            fraudScore = explicitFraud.coerceIn(0, 100)
            purityScore = (100 - fraudScore).coerceIn(0, 100)
        } else if (hasRiskFlags) {
            var score = 100
            if (isTor == true) score -= 55
            if (isAbuser == true) score -= 35
            if (isProxy == true) score -= 25
            if (isVpn == true) score -= 20
            if (isDatacenter == true || isResidential == false) score -= 20
            if (isBroadcast == true) score -= 10
            purityScore = score.coerceIn(0, 100)
            fraudScore = (100 - purityScore).coerceIn(0, 100)
        } else {
            purityScore = null
            fraudScore = null
        }

        val ipType = when {
            isMobile == true -> context.getString(DesignR.string.ip_purity_type_mobile)
            isResidential == true -> context.getString(DesignR.string.ip_purity_type_residential)
            isDatacenter == true || isResidential == false -> context.getString(DesignR.string.ip_purity_type_datacenter)
            else -> ""
        }

        return IpPurityResult(
            ip = ip,
            location = location,
            asn = asn,
            isp = isp,
            ipType = ipType,
            purityScore = purityScore,
            fraudScore = fraudScore,
            level = levelForScore(purityScore),
            riskItems = risks,
            sourceName = source.name,
            sourceUrl = source.url,
            routeDescription = routeDescription,
            latencyMs = latencyMs,
            rawResponse = prettyJson,
        )
    }

    private fun levelForScore(score: Int?): PurityLevel = when {
        score == null -> PurityLevel.InfoOnly
        score >= 80 -> PurityLevel.Pure
        score >= 65 -> PurityLevel.Good
        score >= 45 -> PurityLevel.Moderate
        score >= 25 -> PurityLevel.Risky
        else -> PurityLevel.HighRisk
    }

    private fun yesNo(context: Context, value: Boolean): String =
        context.getString(if (value) DesignR.string.ip_purity_yes else DesignR.string.ip_purity_no)

    private fun joinNonBlank(vararg parts: String?): String =
        parts.mapNotNull { it?.trim()?.takeIf(String::isNotEmpty) }.distinct().joinToString(" · ")

    private fun firstNonBlank(vararg parts: String?): String =
        parts.firstOrNull { !it.isNullOrBlank() }?.trim().orEmpty()

    private fun JSONObject.optBooleanOrNull(key: String): Boolean? {
        if (!has(key) || isNull(key)) return null
        val value = opt(key)
        return when (value) {
            is Boolean -> value
            is String -> when (value.lowercase(Locale.ROOT)) {
                "true", "yes", "1" -> true
                "false", "no", "0" -> false
                else -> null
            }
            is Number -> value.toInt() != 0
            else -> null
        }
    }

    private fun JSONObject.optIntOrNull(key: String): Int? {
        if (!has(key) || isNull(key)) return null
        val value = opt(key)
        return when (value) {
            is Number -> value.toInt()
            is String -> value.trim().toDoubleOrNull()?.toInt()
            else -> null
        }
    }
}

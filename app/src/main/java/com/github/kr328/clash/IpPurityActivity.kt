package com.github.kr328.clash

import android.content.Intent
import android.net.Uri
import com.github.kr328.clash.core.Clash
import com.github.kr328.clash.design.IpPurityDesign
import com.github.kr328.clash.design.model.IpPurityApiSource
import com.github.kr328.clash.design.model.IpTestWebsite
import com.github.kr328.clash.design.ui.ToastDuration
import com.github.kr328.clash.ipcheck.IpPurityChecker
import com.github.kr328.clash.util.withClash
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import java.net.Proxy
import java.util.UUID
import com.github.kr328.clash.design.R as DesignR

class IpPurityActivity : BaseActivity<IpPurityDesign>() {
    private var lastDetectedIp: String? = null
    private var activeTestJob: Job? = null

    override suspend fun main() {
        val design = IpPurityDesign(this)

        setContentDesign(design)

        var apiSources = loadAllApiSources()
        var websites = loadAllWebsites()
        var selectedApiId = uiStore.ipPuritySelectedApiId.takeIf { id ->
            apiSources.any { it.id == id }
        } ?: apiSources.first().id

        design.setApiSources(apiSources, selectedApiId)
        design.setWebsites(websites)

        fun triggerTest() {
            val source = apiSources.find { it.id == selectedApiId } ?: apiSources.first()
            activeTestJob?.cancel()
            activeTestJob = launch {
                runCheck(design, source)
            }
        }

        triggerTest()

        while (isActive) {
            select<Unit> {
                events.onReceive {
                    when (it) {
                        Event.ClashStart, Event.ClashStop -> Unit
                        else -> Unit
                    }
                }
                design.requests.onReceive { request ->
                    when (request) {
                        IpPurityDesign.Request.RunTest -> {
                            triggerTest()
                        }
                        is IpPurityDesign.Request.SelectApiSource -> {
                            selectedApiId = request.sourceId
                            uiStore.ipPuritySelectedApiId = selectedApiId
                            design.setApiSources(apiSources, selectedApiId)
                            triggerTest()
                        }
                        is IpPurityDesign.Request.AddCustomApi -> {
                            val newApi = IpPurityApiSource(
                                id = "custom_api_${UUID.randomUUID()}",
                                name = request.name,
                                url = request.url,
                                builtIn = false,
                            )
                            val updatedCustom = IpPurityChecker.decodeCustomApis(uiStore.ipPurityCustomApis) + newApi
                            uiStore.ipPurityCustomApis = IpPurityChecker.encodeCustomApis(updatedCustom)
                            apiSources = loadAllApiSources()
                            selectedApiId = newApi.id
                            uiStore.ipPuritySelectedApiId = selectedApiId
                            design.setApiSources(apiSources, selectedApiId)
                            triggerTest()
                        }
                        is IpPurityDesign.Request.RemoveCustomApi -> {
                            val updatedCustom = IpPurityChecker.decodeCustomApis(uiStore.ipPurityCustomApis)
                                .filterNot { it.id == request.sourceId }
                            uiStore.ipPurityCustomApis = IpPurityChecker.encodeCustomApis(updatedCustom)
                            apiSources = loadAllApiSources()
                            if (selectedApiId == request.sourceId) {
                                selectedApiId = apiSources.first().id
                                uiStore.ipPuritySelectedApiId = selectedApiId
                            }
                            design.setApiSources(apiSources, selectedApiId)
                        }
                        is IpPurityDesign.Request.OpenWebsite -> {
                            openExternalWebsite(design, request.website)
                        }
                        is IpPurityDesign.Request.AddCustomWebsite -> {
                            val newWebsite = IpTestWebsite(
                                id = "custom_web_${UUID.randomUUID()}",
                                name = request.name,
                                url = request.url,
                                description = "",
                                builtIn = false,
                            )
                            val updatedCustom = IpPurityChecker.decodeCustomWebsites(uiStore.ipPurityCustomWebsites) + newWebsite
                            uiStore.ipPurityCustomWebsites = IpPurityChecker.encodeCustomWebsites(updatedCustom)
                            websites = loadAllWebsites()
                            design.setWebsites(websites)
                        }
                        is IpPurityDesign.Request.RemoveCustomWebsite -> {
                            val updatedCustom = IpPurityChecker.decodeCustomWebsites(uiStore.ipPurityCustomWebsites)
                                .filterNot { it.id == request.websiteId }
                            uiStore.ipPurityCustomWebsites = IpPurityChecker.encodeCustomWebsites(updatedCustom)
                            websites = loadAllWebsites()
                            design.setWebsites(websites)
                        }
                    }
                }
            }
        }
    }

    private fun loadAllApiSources(): List<IpPurityApiSource> {
        return IpPurityChecker.builtInApiSources() +
            IpPurityChecker.decodeCustomApis(uiStore.ipPurityCustomApis)
    }

    private fun loadAllWebsites(): List<IpTestWebsite> {
        return IpPurityChecker.builtInWebsites(this) +
            IpPurityChecker.decodeCustomWebsites(uiStore.ipPurityCustomWebsites)
    }

    private suspend fun runCheck(design: IpPurityDesign, source: IpPurityApiSource) {
        val running = clashRunning
        val enableVpn = uiStore.enableVpn
        val proxyPort = if (running && !enableVpn) resolveLocalProxyPort() else null
        val routeHint = IpPurityChecker.describeRoute(this, running, enableVpn, proxyPort)

        design.setTesting(true, routeHint)

        try {
            val result = IpPurityChecker.check(
                context = this,
                source = source,
                clashRunning = running,
                enableVpn = enableVpn,
                proxyPort = proxyPort,
            )
            lastDetectedIp = result.ip
            design.setResult(result)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            design.setError(e.message ?: e.javaClass.simpleName, routeHint)
        }
    }

    private suspend fun resolveLocalProxyPort(): IpPurityChecker.ProxyPortInfo? {
        return runCatching {
            val session = withClash { queryOverride(Clash.OverrideSlot.Session) }
            val persist = withClash { queryOverride(Clash.OverrideSlot.Persist) }

            val mixedPort = listOfNotNull(session.mixedPort, persist.mixedPort)
                .firstOrNull { it in 1..65535 }
            if (mixedPort != null) {
                return@runCatching IpPurityChecker.ProxyPortInfo(
                    type = Proxy.Type.HTTP,
                    port = mixedPort,
                    label = "HTTP 127.0.0.1:$mixedPort",
                )
            }

            val httpPort = listOfNotNull(session.httpPort, persist.httpPort)
                .firstOrNull { it in 1..65535 }
            if (httpPort != null) {
                return@runCatching IpPurityChecker.ProxyPortInfo(
                    type = Proxy.Type.HTTP,
                    port = httpPort,
                    label = "HTTP 127.0.0.1:$httpPort",
                )
            }

            val socksPort = listOfNotNull(session.socksPort, persist.socksPort)
                .firstOrNull { it in 1..65535 }
            if (socksPort != null) {
                return@runCatching IpPurityChecker.ProxyPortInfo(
                    type = Proxy.Type.SOCKS,
                    port = socksPort,
                    label = "SOCKS5 127.0.0.1:$socksPort",
                )
            }

            null
        }.getOrNull()
    }

    private suspend fun openExternalWebsite(design: IpPurityDesign, website: IpTestWebsite) {
        val targetUrl = IpPurityChecker.resolveWebsiteUrl(website.url, lastDetectedIp)
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(targetUrl)))
        } catch (_: Exception) {
            design.showToast(DesignR.string.ip_purity_open_browser_failed, ToastDuration.Short)
        }
    }
}

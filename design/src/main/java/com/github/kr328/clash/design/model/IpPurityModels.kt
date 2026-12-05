package com.github.kr328.clash.design.model

data class IpPurityApiSource(
    val id: String,
    val name: String,
    val url: String,
    val builtIn: Boolean = false,
)

data class IpTestWebsite(
    val id: String,
    val name: String,
    val url: String,
    val description: String = "",
    val builtIn: Boolean = false,
)

enum class PurityLevel {
    Pure,
    Good,
    Moderate,
    Risky,
    HighRisk,
    InfoOnly,
}

data class IpPurityRiskItem(
    val label: String,
    val value: String,
    val isWarning: Boolean = false,
)

data class IpPurityResult(
    val ip: String,
    val location: String,
    val asn: String,
    val isp: String,
    val ipType: String,
    val purityScore: Int?,
    val fraudScore: Int?,
    val level: PurityLevel,
    val riskItems: List<IpPurityRiskItem>,
    val sourceName: String,
    val sourceUrl: String,
    val routeDescription: String,
    val latencyMs: Long,
    val rawResponse: String,
)

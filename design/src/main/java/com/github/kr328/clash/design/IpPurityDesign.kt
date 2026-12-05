package com.github.kr328.clash.design

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.core.content.getSystemService
import androidx.core.widget.doOnTextChanged
import com.github.kr328.clash.design.databinding.DesignIpPurityBinding
import com.github.kr328.clash.design.databinding.DialogIpCustomSiteBinding
import com.github.kr328.clash.design.model.IpPurityApiSource
import com.github.kr328.clash.design.model.IpPurityResult
import com.github.kr328.clash.design.model.IpTestWebsite
import com.github.kr328.clash.design.model.PurityLevel
import com.github.kr328.clash.design.ui.ToastDuration
import com.github.kr328.clash.design.util.applyFrom
import com.github.kr328.clash.design.util.bindAppBarElevation
import com.github.kr328.clash.design.util.layoutInflater
import com.github.kr328.clash.design.util.resolveThemedColor
import com.github.kr328.clash.design.util.root
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class IpPurityDesign(context: Context) : Design<IpPurityDesign.Request>(context) {
    sealed class Request {
        object RunTest : Request()
        data class SelectApiSource(val sourceId: String) : Request()
        data class AddCustomApi(val name: String, val url: String) : Request()
        data class RemoveCustomApi(val sourceId: String) : Request()
        data class OpenWebsite(val website: IpTestWebsite) : Request()
        data class AddCustomWebsite(val name: String, val url: String) : Request()
        data class RemoveCustomWebsite(val websiteId: String) : Request()
    }

    private val binding = DesignIpPurityBinding
        .inflate(context.layoutInflater, context.root, false)

    private var apiSources: List<IpPurityApiSource> = emptyList()
    private var selectedApiId: String = ""
    private var currentResult: IpPurityResult? = null
    private var isTesting: Boolean = false

    override val root: View
        get() = binding.root

    init {
        binding.self = this
        binding.activityBarLayout.applyFrom(context)
        binding.scrollRoot.bindAppBarElevation(binding.activityBarLayout)

        binding.ipText.setOnClickListener {
            val ip = currentResult?.ip ?: return@setOnClickListener
            copyText("IP", ip)
        }
    }

    fun requestRunTest() {
        if (!isTesting) {
            requests.trySend(Request.RunTest)
        }
    }

    suspend fun setTesting(testing: Boolean, routeHint: String) {
        withContext(Dispatchers.Main) {
            isTesting = testing
            binding.testButton.isEnabled = !testing
            binding.refreshView.isEnabled = !testing
            binding.refreshView.alpha = if (testing) 0.4f else 1.0f

            if (testing) {
                binding.scoreProgress.visibility = View.VISIBLE
                binding.scoreText.text = context.getString(R.string.loading)
                binding.scoreText.setTextColor(context.resolveThemedColor(androidx.appcompat.R.attr.colorControlNormal))
                binding.fraudScoreText.visibility = View.GONE
                binding.levelBadge.visibility = View.GONE
                binding.statusText.text = "${context.getString(R.string.ip_purity_testing)}\n$routeHint"
            } else {
                binding.scoreProgress.visibility = View.GONE
            }
        }
    }

    suspend fun setResult(result: IpPurityResult) {
        withContext(Dispatchers.Main) {
            currentResult = result
            isTesting = false

            binding.testButton.isEnabled = true
            binding.testButton.setText(R.string.ip_purity_retest)
            binding.refreshView.isEnabled = true
            binding.refreshView.alpha = 1.0f
            binding.copyButton.isEnabled = true
            binding.scoreProgress.visibility = View.GONE

            val levelColor = colorForLevel(result.level)
            binding.levelBadge.visibility = View.VISIBLE
            binding.levelBadge.text = labelForLevel(result.level)
            binding.levelBadge.background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dpToPx(12f)
                setColor(levelColor)
            }

            if (result.purityScore != null) {
                binding.scoreText.text = "${result.purityScore} / 100"
                binding.scoreText.setTextColor(levelColor)
            } else {
                binding.scoreText.text = context.getString(R.string.ip_purity_level_info_only)
                binding.scoreText.setTextColor(levelColor)
            }

            if (result.fraudScore != null) {
                binding.fraudScoreText.visibility = View.VISIBLE
                binding.fraudScoreText.text = "${context.getString(R.string.ip_purity_fraud_score_label)}: ${result.fraudScore}"
            } else {
                binding.fraudScoreText.visibility = View.GONE
            }

            binding.ipText.visibility = View.VISIBLE
            binding.ipText.text = result.ip

            binding.statusText.text = buildString {
                append(result.routeDescription)
                append(" · ")
                append("${result.latencyMs} ms")
                append(" · ")
                append(result.sourceName)
                append("\n")
                append(context.getString(R.string.ip_purity_tap_to_copy_ip))
            }

            binding.detailsCard.visibility = View.VISIBLE
            val unknown = context.getString(R.string.ip_purity_field_unknown)
            binding.detailLocation.text = result.location.ifBlank { unknown }
            binding.detailAsn.text = result.asn.ifBlank { unknown }
            binding.detailIsp.text = result.isp.ifBlank { unknown }
            binding.detailType.text = result.ipType.ifBlank { unknown }

            binding.riskContainer.removeAllViews()
            if (result.riskItems.isEmpty()) {
                binding.riskDivider.visibility = View.GONE
            } else {
                binding.riskDivider.visibility = View.VISIBLE
                result.riskItems.forEach { item ->
                    val row = LinearLayout(context).apply {
                        orientation = LinearLayout.HORIZONTAL
                        layoutParams = LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT
                        ).apply {
                            bottomMargin = dpToPx(6f).toInt()
                        }
                    }

                    val labelView = TextView(context).apply {
                        layoutParams = LinearLayout.LayoutParams(
                            dpToPx(130f).toInt(),
                            ViewGroup.LayoutParams.WRAP_CONTENT
                        )
                        text = item.label
                        alpha = 0.72f
                        setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                    }

                    val valueView = TextView(context).apply {
                        layoutParams = LinearLayout.LayoutParams(
                            0,
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            1f
                        )
                        text = item.value
                        setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                        if (item.isWarning) {
                            setTypeface(typeface, Typeface.BOLD)
                            setTextColor(Color.parseColor("#E53935"))
                        }
                    }

                    row.addView(labelView)
                    row.addView(valueView)
                    binding.riskContainer.addView(row)
                }
            }
        }
    }

    suspend fun setError(message: String, routeHint: String) {
        withContext(Dispatchers.Main) {
            isTesting = false
            binding.testButton.isEnabled = true
            binding.testButton.setText(R.string.ip_purity_retest)
            binding.refreshView.isEnabled = true
            binding.refreshView.alpha = 1.0f
            binding.scoreProgress.visibility = View.GONE

            binding.levelBadge.visibility = View.VISIBLE
            binding.levelBadge.text = context.getString(R.string.ip_purity_error_title)
            binding.levelBadge.background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dpToPx(12f)
                setColor(Color.parseColor("#D32F2F"))
            }

            binding.scoreText.text = "--"
            binding.scoreText.setTextColor(Color.parseColor("#D32F2F"))
            binding.fraudScoreText.visibility = View.GONE
            binding.statusText.text = "$message\n$routeHint"
        }
    }

    suspend fun setApiSources(sources: List<IpPurityApiSource>, selectedId: String) {
        withContext(Dispatchers.Main) {
            apiSources = sources
            selectedApiId = selectedId

            val selected = sources.find { it.id == selectedId } ?: sources.firstOrNull()
            binding.currentApiName.text = selected?.name ?: "-"
            binding.currentApiUrl.text = selected?.url ?: "-"
            binding.manageApiButton.visibility =
                if (sources.any { !it.builtIn }) View.VISIBLE else View.GONE
        }
    }

    suspend fun setWebsites(websites: List<IpTestWebsite>) {
        withContext(Dispatchers.Main) {
            binding.websitesContainer.removeAllViews()

            val selectableAttr = TypedValue()
            context.theme.resolveAttribute(android.R.attr.selectableItemBackground, selectableAttr, true)
            val dividerColor = context.resolveThemedColor(androidx.appcompat.R.attr.colorControlHighlight)

            websites.forEachIndexed { index, site ->
                if (index > 0) {
                    val divider = View(context).apply {
                        layoutParams = LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT,
                            dpToPx(1f).toInt().coerceAtLeast(1)
                        )
                        setBackgroundColor(dividerColor)
                    }
                    binding.websitesContainer.addView(divider)
                }

                val row = LinearLayout(context).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    layoutParams = LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT
                    )
                    setPadding(0, dpToPx(10f).toInt(), 0, dpToPx(10f).toInt())
                    setBackgroundResource(selectableAttr.resourceId)
                    isClickable = true
                    isFocusable = true
                    setOnClickListener {
                        requests.trySend(Request.OpenWebsite(site))
                    }
                }

                val textColumn = LinearLayout(context).apply {
                    orientation = LinearLayout.VERTICAL
                    layoutParams = LinearLayout.LayoutParams(
                        0,
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        1f
                    )
                }

                val titleView = TextView(context).apply {
                    text = site.name
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
                    setTypeface(typeface, Typeface.BOLD)
                }

                val subtitleView = TextView(context).apply {
                    text = if (site.description.isNotBlank()) {
                        "${site.description}\n${site.url}"
                    } else {
                        site.url
                    }
                    alpha = 0.7f
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                }

                textColumn.addView(titleView)
                textColumn.addView(subtitleView)
                row.addView(textColumn)

                if (!site.builtIn) {
                    val deleteIcon = ImageView(context).apply {
                        val size = dpToPx(36f).toInt()
                        layoutParams = LinearLayout.LayoutParams(size, size).apply {
                            marginStart = dpToPx(4f).toInt()
                        }
                        val pad = dpToPx(6f).toInt()
                        setPadding(pad, pad, pad, pad)
                        setImageResource(R.drawable.ic_baseline_delete)
                        setBackgroundResource(selectableAttr.resourceId)
                        contentDescription = context.getString(R.string.delete)
                        setOnClickListener {
                            MaterialAlertDialogBuilder(context)
                                .setTitle(R.string.delete)
                                .setMessage(context.getString(R.string.ip_purity_website_remove_confirm, site.name))
                                .setPositiveButton(R.string.ok) { _, _ ->
                                    requests.trySend(Request.RemoveCustomWebsite(site.id))
                                }
                                .setNegativeButton(R.string.cancel, null)
                                .show()
                        }
                    }
                    row.addView(deleteIcon)
                }

                val openIcon = ImageView(context).apply {
                    val size = dpToPx(24f).toInt()
                    layoutParams = LinearLayout.LayoutParams(size, size).apply {
                        marginStart = dpToPx(8f).toInt()
                    }
                    setImageResource(R.drawable.ic_baseline_open_in_new)
                    alpha = 0.75f
                }
                row.addView(openIcon)

                binding.websitesContainer.addView(row)
            }
        }
    }

    fun showSelectApiDialog() {
        if (apiSources.isEmpty()) return

        val labels = apiSources.map { "${it.name}\n${it.url}" }.toTypedArray()
        val checkedIndex = apiSources.indexOfFirst { it.id == selectedApiId }.coerceAtLeast(0)

        MaterialAlertDialogBuilder(context)
            .setTitle(R.string.ip_purity_api_select_title)
            .setSingleChoiceItems(labels, checkedIndex) { dialog, which ->
                val chosen = apiSources.getOrNull(which)
                if (chosen != null) {
                    requests.trySend(Request.SelectApiSource(chosen.id))
                }
                dialog.dismiss()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    fun showAddCustomApiDialog() {
        showCustomSiteDialog(
            titleRes = R.string.ip_purity_api_add,
            urlHintRes = R.string.ip_purity_custom_api_url_hint,
        ) { name, url ->
            requests.trySend(Request.AddCustomApi(name, url))
        }
    }

    fun showManageCustomApiDialog() {
        val customApis = apiSources.filter { !it.builtIn }
        if (customApis.isEmpty()) {
            launch {
                showToast(R.string.ip_purity_api_custom_empty, ToastDuration.Short)
            }
            return
        }

        val labels = customApis.map { "${it.name}\n${it.url}" }.toTypedArray()
        MaterialAlertDialogBuilder(context)
            .setTitle(R.string.ip_purity_api_remove_title)
            .setItems(labels) { _, which ->
                val item = customApis.getOrNull(which) ?: return@setItems
                requests.trySend(Request.RemoveCustomApi(item.id))
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    fun showAddCustomWebsiteDialog() {
        showCustomSiteDialog(
            titleRes = R.string.ip_purity_website_add,
            urlHintRes = R.string.ip_purity_custom_web_url_hint,
        ) { name, url ->
            requests.trySend(Request.AddCustomWebsite(name, url))
        }
    }

    fun copySummary() {
        val r = currentResult ?: return
        val summary = buildString {
            append("IP: ").append(r.ip).append('\n')
            if (r.purityScore != null) {
                append("${context.getString(R.string.ip_purity_score_label)}: ${r.purityScore}/100 (${labelForLevel(r.level)})\n")
            }
            if (r.fraudScore != null) {
                append("${context.getString(R.string.ip_purity_fraud_score_label)}: ${r.fraudScore}\n")
            }
            if (r.location.isNotBlank()) append("${context.getString(R.string.ip_purity_field_location)}: ${r.location}\n")
            if (r.asn.isNotBlank()) append("${context.getString(R.string.ip_purity_field_asn)}: ${r.asn}\n")
            if (r.isp.isNotBlank()) append("${context.getString(R.string.ip_purity_field_isp)}: ${r.isp}\n")
            if (r.ipType.isNotBlank()) append("${context.getString(R.string.ip_purity_field_type)}: ${r.ipType}\n")
            r.riskItems.forEach { append("${it.label}: ${it.value}\n") }
            append("Source: ${r.sourceName} (${r.latencyMs} ms)")
        }
        copyText("IP Purity", summary)
    }

    fun showRawResponse() {
        val raw = currentResult?.rawResponse ?: return
        val textView = TextView(context).apply {
            text = raw
            typeface = Typeface.MONOSPACE
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTextIsSelectable(true)
            val pad = dpToPx(18f).toInt()
            setPadding(pad, pad, pad, pad)
        }
        val scrollView = ScrollView(context).apply {
            addView(textView)
        }
        MaterialAlertDialogBuilder(context)
            .setTitle(R.string.ip_purity_view_raw)
            .setView(scrollView)
            .setPositiveButton(R.string.ok, null)
            .setNeutralButton(R.string.age_key_copy) { _, _ ->
                copyText("Raw Response", raw)
            }
            .show()
    }

    private fun showCustomSiteDialog(
        titleRes: Int,
        urlHintRes: Int,
        onConfirm: (name: String, url: String) -> Unit,
    ) {
        val dialogBinding = DialogIpCustomSiteBinding
            .inflate(context.layoutInflater, context.root, false)
        dialogBinding.nameLayout.hint = context.getString(R.string.ip_purity_custom_name_hint)
        dialogBinding.urlLayout.hint = context.getString(urlHintRes)

        val dialog = MaterialAlertDialogBuilder(context)
            .setTitle(titleRes)
            .setView(dialogBinding.root)
            .setPositiveButton(R.string.ok, null)
            .setNegativeButton(R.string.cancel, null)
            .create()

        dialog.setOnShowListener {
            val positive = dialog.getButton(androidx.appcompat.app.AlertDialog.BUTTON_POSITIVE)

            fun validate(): Boolean {
                val rawUrl = dialogBinding.urlField.text?.toString()?.trim().orEmpty()
                val valid = rawUrl.isNotBlank() && !rawUrl.contains(" ")
                dialogBinding.urlLayout.error =
                    if (!valid && rawUrl.isNotEmpty()) context.getString(R.string.invalid_url) else null
                positive.isEnabled = valid
                return valid
            }

            positive.isEnabled = false
            dialogBinding.urlField.doOnTextChanged { _, _, _, _ -> validate() }

            positive.setOnClickListener {
                if (!validate()) return@setOnClickListener
                val rawUrl = dialogBinding.urlField.text?.toString()?.trim().orEmpty()
                val normalizedUrl = if (
                    rawUrl.startsWith("http://", ignoreCase = true) ||
                    rawUrl.startsWith("https://", ignoreCase = true)
                ) rawUrl else "https://$rawUrl"
                val rawName = dialogBinding.nameField.text?.toString()?.trim().orEmpty()
                val displayName = rawName.ifBlank {
                    normalizedUrl
                        .removePrefix("https://")
                        .removePrefix("http://")
                        .substringBefore("/")
                }
                onConfirm(displayName, normalizedUrl)
                dialog.dismiss()
            }
        }

        dialog.show()
    }

    private fun copyText(label: String, text: String) {
        val clipboard = context.getSystemService<ClipboardManager>() ?: return
        clipboard.setPrimaryClip(ClipData.newPlainText(label, text))
        launch {
            showToast(R.string.copied, ToastDuration.Short)
        }
    }

    private fun labelForLevel(level: PurityLevel): String = when (level) {
        PurityLevel.Pure -> context.getString(R.string.ip_purity_level_pure)
        PurityLevel.Good -> context.getString(R.string.ip_purity_level_good)
        PurityLevel.Moderate -> context.getString(R.string.ip_purity_level_moderate)
        PurityLevel.Risky -> context.getString(R.string.ip_purity_level_risky)
        PurityLevel.HighRisk -> context.getString(R.string.ip_purity_level_high_risk)
        PurityLevel.InfoOnly -> context.getString(R.string.ip_purity_level_info_only)
    }

    private fun colorForLevel(level: PurityLevel): Int = when (level) {
        PurityLevel.Pure -> Color.parseColor("#2E7D32")
        PurityLevel.Good -> Color.parseColor("#00897B")
        PurityLevel.Moderate -> Color.parseColor("#FB8C00")
        PurityLevel.Risky -> Color.parseColor("#EF6C00")
        PurityLevel.HighRisk -> Color.parseColor("#D32F2F")
        PurityLevel.InfoOnly -> context.resolveThemedColor(com.google.android.material.R.attr.colorPrimary)
    }

    private fun dpToPx(dp: Float): Float {
        return TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            dp,
            context.resources.displayMetrics
        )
    }
}

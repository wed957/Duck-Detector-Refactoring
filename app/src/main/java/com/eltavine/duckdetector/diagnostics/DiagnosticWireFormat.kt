/*
 * Copyright 2026 Duck Apps Contributor
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.eltavine.duckdetector.diagnostics

import android.os.Process
import com.eltavine.duckdetector.BuildConfig
import org.json.JSONArray
import org.json.JSONObject

internal object DiagnosticWireFormat {
    fun metadata(store: DiagnosticStore): JSONObject = JSONObject()
        .put("protocol", 1)
        .put("instance", store.instance)
        .put("attached", store.isAttached())
        .put("version", BuildConfig.VERSION_NAME)
        .put("version_code", BuildConfig.VERSION_CODE)
        .put("build_hash", BuildConfig.BUILD_HASH)
        .put("build_time_utc", BuildConfig.BUILD_TIME_UTC)
        .put("app_uid", Process.myUid())
        .put("app_pid", Process.myPid())

    fun status(store: DiagnosticStore): String = encodeDetectors(store, includeReport = false)

    fun snapshot(store: DiagnosticStore): String = encodeDetectors(store, includeReport = true)

    fun events(store: DiagnosticStore, after: Long): String {
        val read = store.read(after)
        return buildString {
            appendLine(metadata(store)
                .put("type", "cursor")
                .put("attached", read.attached)
                .put("oldest_sequence", read.oldestSequence)
                .put("newest_sequence", read.newestSequence)
                .put("gap", read.gap)
                .put("reset", read.reset)
                .toString())
            read.events.forEach { event ->
                val value = event.snapshot?.let { snapshot(it, includeReport = true) } ?: JSONObject()
                appendLine(value
                    .put("sequence", event.sequence)
                    .put("epoch_ms", event.epochMillis)
                    .put("type", event.type)
                    .put("detail", event.detail)
                    .put("report_truncated", event.reportTruncated)
                    .toString())
            }
        }
    }

    private fun encodeDetectors(store: DiagnosticStore, includeReport: Boolean): String {
        val items = store.status()
        val anomalies = items.filter { it.ready && it.anomaly }.map { it.id }
        return metadata(store)
            .put("ready_count", items.count { it.ready })
            .put("total_count", items.size)
            .put("anomaly_count", anomalies.size)
            .put("anomaly_ids", JSONArray(anomalies))
            .put("detectors", JSONArray(items.map { snapshot(it, includeReport = includeReport) }))
            .toString() + "\n"
    }

    private fun snapshot(value: DiagnosticSnapshot, includeReport: Boolean): JSONObject = JSONObject()
        .put("id", value.id)
        .put("title", value.title)
        .put("ready", value.ready)
        .put("phase", value.phase)
        .put("severity", value.severity)
        .put("anomaly", value.anomaly)
        .put("headline", value.headline)
        .put("request_id", value.requestId ?: JSONObject.NULL)
        .put("elapsed_ms", value.elapsedMillis ?: JSONObject.NULL)
        .apply { if (includeReport) put("report", value.report) }
}

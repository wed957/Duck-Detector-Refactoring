/*
 * Copyright 2026 Duck Apps Contributor
 * If you have any questions, suggestions, or other inquiries, please email Eltavine <me@eltavine.com>.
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

package com.eltavine.duckdetector.ui

import android.widget.Toast
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import com.eltavine.duckdetector.BuildConfig
import com.eltavine.duckdetector.R
import com.eltavine.duckdetector.core.ui.copyPlainTextToClipboard
import com.eltavine.duckdetector.core.ui.openExternalUri
import com.eltavine.duckdetector.features.update.domain.AvailableNightlyUpdate
import com.eltavine.duckdetector.features.update.domain.UpdateInstallResult
import com.eltavine.duckdetector.features.update.presentation.UpdateDownloadState
import com.eltavine.duckdetector.features.update.ui.NightlyUpdateDialog
import io.github.xiaotong6666.uihelper.dialog.rememberRetainedDialogPayload

@Composable
internal fun AppUpdateDialogHost(
    visibleUpdate: AvailableNightlyUpdate?,
    availableUpdate: AvailableNightlyUpdate?,
    downloadState: UpdateDownloadState,
    onDismiss: () -> Unit,
    onInstallDownloaded: () -> UpdateInstallResult,
    onDownloadUpdate: () -> Unit,
) {
    val context = LocalContext.current
    val updateOpenFailedMessage = stringResource(R.string.update_open_failed)
    val updateInstallPermissionMessage = stringResource(R.string.update_install_permission_required)
    val updateApkUnavailableMessage = stringResource(R.string.update_apk_unavailable)
    val updateInstallFailedMessage = stringResource(R.string.update_install_failed)
    val fallbackCopiedOpenedMessage = stringResource(R.string.update_install_fallback_copied_opened)
    val fallbackCopiedOnlyMessage = stringResource(R.string.update_install_fallback_copied_only)
    val fallbackOpenedOnlyMessage = stringResource(R.string.update_install_fallback_opened_only)
    val fallbackCopiedConfirmation = stringResource(R.string.update_install_link_copied)
    val updateDialogPayload = rememberRetainedDialogPayload(visibleUpdate)

    updateDialogPayload.value?.let { update ->
        NightlyUpdateDialog(
            show = visibleUpdate != null,
            currentVersionName = BuildConfig.VERSION_NAME,
            update = update,
            downloadState = downloadState,
            onDismiss = onDismiss,
            onDismissFinished = updateDialogPayload.onDismissFinished,
            onViewChanges = {
                if (!openExternalUri(context, update.compareUrl)) {
                    Toast.makeText(context, updateOpenFailedMessage, Toast.LENGTH_SHORT).show()
                }
            },
            onConfirm = {
                when (downloadState) {
                    is UpdateDownloadState.Ready -> {
                        when (val installResult = onInstallDownloaded()) {
                            UpdateInstallResult.PermissionRequired -> Toast.makeText(
                                context,
                                updateInstallPermissionMessage,
                                Toast.LENGTH_LONG,
                            ).show()

                            UpdateInstallResult.ApkUnavailable,
                            UpdateInstallResult.Failed -> {
                                val fallback = fallbackFromFailedLocalInstall(
                                    result = installResult,
                                    downloadUrl = availableUpdate?.downloadUrl,
                                    copy = { url ->
                                        copyPlainTextToClipboard(
                                            context,
                                            "Duck Detector APK",
                                            url,
                                            fallbackCopiedConfirmation,
                                        )
                                    },
                                    open = { url -> openExternalUri(context, url) },
                                )
                                val message = when {
                                    fallback?.let { it.copied && it.browserOpened } == true -> fallbackCopiedOpenedMessage
                                    fallback?.copied == true -> fallbackCopiedOnlyMessage
                                    fallback?.browserOpened == true -> fallbackOpenedOnlyMessage
                                    installResult == UpdateInstallResult.ApkUnavailable -> updateApkUnavailableMessage
                                    else -> updateInstallFailedMessage
                                }
                                Toast.makeText(context, message, Toast.LENGTH_LONG).show()
                            }

                            UpdateInstallResult.Launched -> Unit
                        }
                    }

                    else -> onDownloadUpdate()
                }
            },
        )
    }
}

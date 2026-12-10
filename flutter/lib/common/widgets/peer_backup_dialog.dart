import 'dart:convert';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/widgets/peer_card.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/models/platform_model.dart';

String _defaultBackupFilename() {
  final now = DateTime.now();
  final y = now.year.toString().padLeft(4, '0');
  final m = now.month.toString().padLeft(2, '0');
  final d = now.day.toString().padLeft(2, '0');
  return 'rustdesk-peers-backup-$y$m$d.rdbackup';
}

Future<void> _refreshUiAfterImport({required bool localPrefsApplied}) async {
  bind.mainLoadRecentPeers();
  bind.mainLoadFavPeers();
  if (localPrefsApplied) {
    final uiType = bind.getLocalFlutterOption(k: kOptionPeerCardUiType);
    if (uiType.isNotEmpty) {
      final parsed = int.tryParse(uiType);
      if (parsed != null) {
        peerCardUiType.value = parsed == 0
            ? PeerUiType.grid
            : parsed == 1
                ? PeerUiType.tile
                : PeerUiType.list;
      }
    }
    final lang = bind.mainGetLocalOption(key: kCommConfKeyLang);
    if (!isWeb) {
      bind.mainChangeLanguage(lang: lang);
      await reloadAllWindows();
    }
  }
}

void showExportPeersDialog() {
  if (isWeb) return;

  bool includePeers = true;
  bool includeLocalPrefs = true;
  bool includePasswords = false;
  bool encryptBackup = false;
  bool obscurePassphrase = true;
  bool isBusy = false;
  String errorMsg = '';

  final passController = TextEditingController();
  final confirmController = TextEditingController();

  gFFI.dialogManager.show((setState, close, context) {
    final needPassphrase = includePasswords || encryptBackup;

    Future<void> onExport() async {
      if (isBusy) return;
      if (!includePeers && !includeLocalPrefs) {
        setState(() {
          errorMsg = translate('Select at least one item to export');
        });
        return;
      }

      final passphrase = needPassphrase ? passController.text : '';
      if (needPassphrase) {
        if (passphrase.isEmpty) {
          setState(() {
            errorMsg = translate('Passphrase is required for saved passwords');
          });
          return;
        }
        if (passphrase.length < 4) {
          setState(() {
            errorMsg = translate('Passphrase must be at least 4 characters');
          });
          return;
        }
        if (passphrase != confirmController.text) {
          setState(() {
            errorMsg = translate('Passphrases do not match');
          });
          return;
        }
      }

      setState(() {
        errorMsg = '';
        isBusy = true;
      });

      try {
        final outputPath = await FilePicker.platform.saveFile(
          dialogTitle: translate('Export Peers'),
          fileName: _defaultBackupFilename(),
          type: FileType.custom,
          allowedExtensions: ['rdbackup', 'json'],
        );
        if (outputPath == null || outputPath.trim().isEmpty) {
          setState(() {
            isBusy = false;
          });
          return;
        }

        final optionsJson = jsonEncode({
          'include_peers': includePeers,
          'include_local_prefs': includeLocalPrefs,
          'include_passwords': includePeers && includePasswords,
          'passphrase': passphrase,
        });

        final rawRes = await bind.mainExportPeerBackup(
          path: outputPath,
          optionsJson: optionsJson,
        );
        final Map<String, dynamic> res = jsonDecode(rawRes);
        if (res['ok'] == true) {
          final peerCount = res['peer_count'] ?? 0;
          final favCount = res['fav_count'] ?? 0;
          final pwdCount = res['passwords_exported'] ?? 0;
          final summary = pwdCount > 0
              ? '${translate('Export completed')}: $peerCount ${translate('Peers')}, $favCount ${translate('Favorites')}, $pwdCount ${translate('Password')}'
              : '${translate('Export completed')}: $peerCount ${translate('Peers')}, $favCount ${translate('Favorites')}';
          close();
          showToast(summary);
        } else {
          setState(() {
            isBusy = false;
            errorMsg = (res['error'] ?? translate('Failed')).toString();
          });
        }
      } catch (e) {
        setState(() {
          isBusy = false;
          errorMsg = e.toString();
        });
      }
    }

    return CustomAlertDialog(
      title: Text(translate('Export Peers')),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            translate('peer_backup_desc'),
            style: TextStyle(
              fontSize: 13,
              color: Theme.of(context).hintColor,
            ),
          ),
          const SizedBox(height: 12),
          CheckboxListTile(
            dense: true,
            contentPadding: EdgeInsets.zero,
            controlAffinity: ListTileControlAffinity.leading,
            value: includePeers,
            title: Text(translate('Peers & connection history')),
            onChanged: isBusy
                ? null
                : (v) {
                    setState(() {
                      includePeers = v ?? false;
                      if (!includePeers) {
                        includePasswords = false;
                      }
                      errorMsg = '';
                    });
                  },
          ),
          CheckboxListTile(
            dense: true,
            contentPadding: EdgeInsets.zero,
            controlAffinity: ListTileControlAffinity.leading,
            value: includeLocalPrefs,
            title: Text(translate('Favorites & UI preferences')),
            onChanged: isBusy
                ? null
                : (v) {
                    setState(() {
                      includeLocalPrefs = v ?? false;
                      errorMsg = '';
                    });
                  },
          ),
          CheckboxListTile(
            dense: true,
            contentPadding: EdgeInsets.zero,
            controlAffinity: ListTileControlAffinity.leading,
            value: includePeers && includePasswords,
            title: Text(translate('Include saved passwords')),
            onChanged: (isBusy || !includePeers)
                ? null
                : (v) {
                    setState(() {
                      includePasswords = v ?? false;
                      if (includePasswords) {
                        encryptBackup = true;
                      }
                      errorMsg = '';
                    });
                  },
          ),
          CheckboxListTile(
            dense: true,
            contentPadding: EdgeInsets.zero,
            controlAffinity: ListTileControlAffinity.leading,
            value: needPassphrase,
            title: Text(translate('Encrypt backup with passphrase')),
            onChanged: (isBusy || includePasswords)
                ? null
                : (v) {
                    setState(() {
                      encryptBackup = v ?? false;
                      errorMsg = '';
                    });
                  },
          ),
          if (needPassphrase) ...[
            const SizedBox(height: 8),
            TextField(
              controller: passController,
              obscureText: obscurePassphrase,
              enabled: !isBusy,
              decoration: InputDecoration(
                labelText: translate('Passphrase'),
                isDense: true,
                suffixIcon: IconButton(
                  icon: Icon(
                    obscurePassphrase ? Icons.visibility_off : Icons.visibility,
                    size: 18,
                  ),
                  onPressed: () {
                    setState(() {
                      obscurePassphrase = !obscurePassphrase;
                    });
                  },
                ),
              ),
              onChanged: (_) {
                if (errorMsg.isNotEmpty) {
                  setState(() => errorMsg = '');
                }
              },
            ),
            const SizedBox(height: 8),
            TextField(
              controller: confirmController,
              obscureText: obscurePassphrase,
              enabled: !isBusy,
              decoration: InputDecoration(
                labelText: translate('Confirm passphrase'),
                isDense: true,
              ),
              onChanged: (_) {
                if (errorMsg.isNotEmpty) {
                  setState(() => errorMsg = '');
                }
              },
            ),
          ],
          if (errorMsg.isNotEmpty) ...[
            const SizedBox(height: 10),
            Text(
              errorMsg,
              style: TextStyle(
                color: Theme.of(context).colorScheme.error,
                fontSize: 12,
              ),
            ),
          ],
          if (isBusy) ...[
            const SizedBox(height: 10),
            const LinearProgressIndicator(),
          ],
        ],
      ),
      actions: [
        dialogButton('Cancel', onPressed: isBusy ? null : close, isOutline: true),
        dialogButton('Export', onPressed: isBusy ? null : onExport),
      ],
      onSubmit: isBusy ? null : onExport,
      onCancel: isBusy ? null : close,
    );
  });
}

Future<void> showImportPeersDialog() async {
  if (isWeb) return;

  final picked = await FilePicker.platform.pickFiles(
    dialogTitle: translate('Import Peers'),
    type: FileType.custom,
    allowedExtensions: ['rdbackup', 'json'],
    allowMultiple: false,
  );
  if (picked == null || picked.files.isEmpty) {
    return;
  }
  final filePath = picked.files.single.path;
  if (filePath == null || filePath.trim().isEmpty) {
    return;
  }

  Map<String, dynamic> info;
  try {
    final rawInspect = await bind.mainInspectPeerBackup(path: filePath);
    info = jsonDecode(rawInspect);
  } catch (e) {
    showToast('${translate('Failed')}: $e');
    return;
  }

  if (info['ok'] != true) {
    showToast((info['error'] ?? translate('Failed')).toString());
    return;
  }

  final bool encrypted = info['encrypted'] == true;
  final bool hasPasswords = info['has_passwords'] == true;
  final int peerCount = (info['peer_count'] as num?)?.toInt() ?? 0;
  final int favCount = (info['fav_count'] as num?)?.toInt() ?? 0;
  final bool hasLocalPrefs = info['has_local_prefs'] == true;
  final String sourceOs = (info['source_os'] ?? '').toString();
  final String exportedAt = (info['exported_at'] ?? '').toString();

  bool importPeers = peerCount > 0;
  bool importLocalPrefs = hasLocalPrefs || favCount > 0;
  bool importPasswords = hasPasswords;
  String mode = 'merge';
  bool obscurePassphrase = true;
  bool isBusy = false;
  String errorMsg = '';

  final passController = TextEditingController();

  gFFI.dialogManager.show((setState, close, context) {
    Widget modeOption(String value, String label) {
      final selected = mode == value;
      return InkWell(
        borderRadius: BorderRadius.circular(6),
        onTap: isBusy
            ? null
            : () {
                setState(() {
                  mode = value;
                });
              },
        child: Padding(
          padding: const EdgeInsets.symmetric(vertical: 4),
          child: Row(
            children: [
              Icon(
                selected
                    ? Icons.radio_button_checked
                    : Icons.radio_button_unchecked,
                size: 18,
                color: selected ? MyTheme.accent : Theme.of(context).hintColor,
              ),
              const SizedBox(width: 8),
              Expanded(child: Text(label)),
            ],
          ),
        ),
      );
    }

    Future<void> onImport() async {
      if (isBusy) return;
      if (!importPeers && !importLocalPrefs) {
        setState(() {
          errorMsg = translate('Select at least one item to import');
        });
        return;
      }
      if (encrypted && passController.text.isEmpty) {
        setState(() {
          errorMsg = translate('Passphrase');
        });
        return;
      }

      setState(() {
        errorMsg = '';
        isBusy = true;
      });

      try {
        final optionsJson = jsonEncode({
          'passphrase': encrypted ? passController.text : '',
          'mode': mode,
          'import_peers': importPeers,
          'import_local_prefs': importLocalPrefs,
          'import_passwords': importPeers && importPasswords,
        });

        final rawRes = await bind.mainImportPeerBackup(
          path: filePath,
          optionsJson: optionsJson,
        );
        final Map<String, dynamic> res = jsonDecode(rawRes);
        if (res['ok'] == true) {
          final added = (res['peers_imported'] as num?)?.toInt() ?? 0;
          final updated = (res['peers_updated'] as num?)?.toInt() ?? 0;
          final pwds = (res['passwords_imported'] as num?)?.toInt() ?? 0;
          final favs = (res['favs_imported'] as num?)?.toInt() ?? 0;
          final prefsApplied = res['local_prefs_applied'] == true;
          final totalPeers = added + updated;

          close();
          await _refreshUiAfterImport(localPrefsApplied: prefsApplied);
          final summary = pwds > 0
              ? '${translate('Import completed')}: $totalPeers ${translate('Peers')}, $favs ${translate('Favorites')}, $pwds ${translate('Password')}'
              : '${translate('Import completed')}: $totalPeers ${translate('Peers')}, $favs ${translate('Favorites')}';
          showToast(summary);
        } else {
          setState(() {
            isBusy = false;
            errorMsg = (res['error'] ?? translate('Failed')).toString();
          });
        }
      } catch (e) {
        setState(() {
          isBusy = false;
          errorMsg = e.toString();
        });
      }
    }

    return CustomAlertDialog(
      title: Text(translate('Import Peers')),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(6),
              border: Border.all(color: Theme.of(context).dividerColor),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  encrypted
                      ? translate('Encrypted backup')
                      : translate('Unencrypted backup'),
                  style: const TextStyle(fontWeight: FontWeight.w600),
                ),
                const SizedBox(height: 4),
                Text(
                  '${translate('Peers')}: $peerCount  •  ${translate('Favorites')}: $favCount',
                  style: const TextStyle(fontSize: 13),
                ),
                if (sourceOs.isNotEmpty)
                  Text(
                    '${translate('Source OS')}: $sourceOs',
                    style: TextStyle(
                      fontSize: 12,
                      color: Theme.of(context).hintColor,
                    ),
                  ),
                if (exportedAt.isNotEmpty)
                  Text(
                    '${translate('Exported at')}: $exportedAt',
                    style: TextStyle(
                      fontSize: 12,
                      color: Theme.of(context).hintColor,
                    ),
                  ),
              ],
            ),
          ),
          const SizedBox(height: 10),
          if (encrypted) ...[
            TextField(
              controller: passController,
              obscureText: obscurePassphrase,
              autofocus: true,
              enabled: !isBusy,
              decoration: InputDecoration(
                labelText: translate('Passphrase'),
                isDense: true,
                suffixIcon: IconButton(
                  icon: Icon(
                    obscurePassphrase ? Icons.visibility_off : Icons.visibility,
                    size: 18,
                  ),
                  onPressed: () {
                    setState(() {
                      obscurePassphrase = !obscurePassphrase;
                    });
                  },
                ),
              ),
              onChanged: (_) {
                if (errorMsg.isNotEmpty) {
                  setState(() => errorMsg = '');
                }
              },
            ),
            const SizedBox(height: 10),
          ],
          Text(
            translate('Import mode'),
            style: const TextStyle(fontWeight: FontWeight.w500, fontSize: 13),
          ),
          const SizedBox(height: 4),
          modeOption('merge', translate('Merge with existing data')),
          modeOption('replace', translate('Replace existing data')),
          const SizedBox(height: 6),
          if (peerCount > 0)
            CheckboxListTile(
              dense: true,
              contentPadding: EdgeInsets.zero,
              controlAffinity: ListTileControlAffinity.leading,
              value: importPeers,
              title: Text(translate('Peers & connection history')),
              onChanged: isBusy
                  ? null
                  : (v) {
                      setState(() {
                        importPeers = v ?? false;
                        if (!importPeers) importPasswords = false;
                        errorMsg = '';
                      });
                    },
            ),
          if (hasLocalPrefs || favCount > 0)
            CheckboxListTile(
              dense: true,
              contentPadding: EdgeInsets.zero,
              controlAffinity: ListTileControlAffinity.leading,
              value: importLocalPrefs,
              title: Text(translate('Favorites & UI preferences')),
              onChanged: isBusy
                  ? null
                  : (v) {
                      setState(() {
                        importLocalPrefs = v ?? false;
                        errorMsg = '';
                      });
                    },
            ),
          if (hasPasswords && peerCount > 0)
            CheckboxListTile(
              dense: true,
              contentPadding: EdgeInsets.zero,
              controlAffinity: ListTileControlAffinity.leading,
              value: importPeers && importPasswords,
              title: Text(translate('Restore saved passwords')),
              onChanged: (isBusy || !importPeers)
                  ? null
                  : (v) {
                      setState(() {
                        importPasswords = v ?? false;
                        errorMsg = '';
                      });
                    },
            ),
          if (errorMsg.isNotEmpty) ...[
            const SizedBox(height: 10),
            Text(
              errorMsg,
              style: TextStyle(
                color: Theme.of(context).colorScheme.error,
                fontSize: 12,
              ),
            ),
          ],
          if (isBusy) ...[
            const SizedBox(height: 10),
            const LinearProgressIndicator(),
          ],
        ],
      ),
      actions: [
        dialogButton('Cancel', onPressed: isBusy ? null : close, isOutline: true),
        dialogButton('Import', onPressed: isBusy ? null : onImport),
      ],
      onSubmit: isBusy ? null : onImport,
      onCancel: isBusy ? null : close,
    );
  });
}

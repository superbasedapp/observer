// telemetryNotice.ts wires telemetryNotice-internals.ts to VS Code and the
// daemon client: after the daemon is up, a pending usage telemetry notice is
// shown once as a notification and recorded as shown (TEL-S1).

import * as vscode from 'vscode';
import type { Client } from './api/client';
import { offerTelemetryNotice, type NoticeOutcome } from './telemetryNotice-internals';

export function showTelemetryNoticeIfPending(client: Client, log: (line: string) => void): Promise<NoticeOutcome> {
  return offerTelemetryNotice({
    fetchNotice: () => client.telemetryNotice(),
    show: (message, actions) => Promise.resolve(vscode.window.showInformationMessage(message, ...actions)),
    recordShown: () => client.recordTelemetryNoticeShown(),
    turnOff: () => client.telemetryConsentOff(),
    openDashboard: () => void vscode.commands.executeCommand('observer.openDashboard'),
    log,
  });
}

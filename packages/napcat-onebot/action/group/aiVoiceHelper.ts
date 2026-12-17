import type { NapCatCore, RawMessage } from 'napcat-core';
import { ChatType, ElementType } from 'napcat-core';
import { MessageUnique } from 'napcat-common/src/message-unique';

const AI_VOICE_RECEIPT_TIMEOUT_MS = 10000;
const AI_VOICE_LISTEN_TIMEOUT_MS = 25000;

let aiVoiceBusy = false;

export async function withAiVoiceLock<T> (operation: () => Promise<T>): Promise<T> {
  if (aiVoiceBusy) {
    throw new Error('AI语音正在生成中，请稍后重试');
  }
  aiVoiceBusy = true;
  try {
    return await operation();
  } finally {
    aiVoiceBusy = false;
  }
}

export interface OwnGroupVoiceWatcher {
  setTarget (fileUuid: string): void;
  waitForReceipt (timeoutMs?: number): Promise<number | null>;
}

export function watchOwnGroupVoice (core: NapCatCore, groupCode: string): OwnGroupVoiceWatcher {
  const groupId = String(groupCode);
  const selfUin = String(core.selfInfo?.uin ?? '');
  const seen = new Map<string, number>();
  let targetFileUuid: string | undefined;
  let resolveFound: ((messageId: number) => void) | undefined;

  const found = new Promise<number>((resolve) => {
    resolveFound = resolve;
  });

  const recordMessage = (message: RawMessage) => {
    if (message.chatType !== ChatType.KCHATTYPEGROUP) return;
    if (String(message.peerUid) !== groupId) return;
    if (selfUin && message.senderUin && String(message.senderUin) !== selfUin) return;
    const ptt = message.elements?.find((element) => element.elementType === ElementType.PTT)?.pttElement;
    if (!ptt?.fileUuid) return;
    const messageId = message.id ?? MessageUnique.getShortIdByMsgId(message.msgId) ??
      MessageUnique.createUniqueMsgId({
        chatType: message.chatType,
        peerUid: message.peerUid,
        guildId: '',
      }, message.msgId);
    seen.set(ptt.fileUuid, messageId);
    if (targetFileUuid && ptt.fileUuid === targetFileUuid) {
      resolveFound?.(messageId);
    }
  };

  const recordMessages = (messages: RawMessage[]) => {
    for (const message of messages ?? []) {
      recordMessage(message);
    }
    return targetFileUuid !== undefined && seen.has(targetFileUuid);
  };

  core.eventWrapper.registerListen(
    'NodeIKernelMsgListener/onRecvMsg',
    (messages) => recordMessages(messages),
    1,
    AI_VOICE_LISTEN_TIMEOUT_MS
  ).catch(() => undefined);
  core.eventWrapper.registerListen(
    'NodeIKernelMsgListener/onAddSendMsg',
    (message) => recordMessages([message]),
    1,
    AI_VOICE_LISTEN_TIMEOUT_MS
  ).catch(() => undefined);
  core.eventWrapper.registerListen(
    'NodeIKernelMsgListener/onMsgInfoListUpdate',
    (messages) => recordMessages(messages),
    1,
    AI_VOICE_LISTEN_TIMEOUT_MS
  ).catch(() => undefined);

  return {
    setTarget (fileUuid: string) {
      targetFileUuid = fileUuid;
      const existing = seen.get(fileUuid);
      if (existing !== undefined) {
        resolveFound?.(existing);
      }
    },
    async waitForReceipt (timeoutMs = AI_VOICE_RECEIPT_TIMEOUT_MS) {
      if (targetFileUuid) {
        const existing = seen.get(targetFileUuid);
        if (existing !== undefined) return existing;
      }
      let timer: ReturnType<typeof setTimeout> | undefined;
      const timeout = new Promise<null>((resolve) => {
        timer = setTimeout(() => resolve(null), timeoutMs);
        timer.unref?.();
      });
      try {
        return await Promise.race([found, timeout]);
      } finally {
        if (timer) clearTimeout(timer);
      }
    },
  };
}

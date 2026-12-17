// StreamBasic must be evaluated before OneBotAction because of their circular import.
import '../napcat-onebot/action/stream/StreamBasic';
import { describe, expect, test, vi } from 'vitest';
import { ChatType, ElementType } from '../napcat-core/types';
import { GetAiRecord } from '../napcat-onebot/action/group/GetAiRecord';
import { SendGroupAiRecord } from '../napcat-onebot/action/group/SendGroupAiRecord';
import { withAiVoiceLock } from '../napcat-onebot/action/group/aiVoiceHelper';

function voiceMessage (fileUuid: string, msgId = 'msg-1') {
  return {
    chatType: ChatType.KCHATTYPEGROUP,
    peerUid: '123',
    senderUin: '10001',
    msgId,
    elements: [
      {
        elementType: ElementType.PTT,
        pttElement: { fileUuid },
      },
    ],
  };
}

describe('AI voice actions', () => {
  test('get_ai_record returns PTT url with bounded request timeout', async () => {
    const getAiVoice = vi.fn().mockResolvedValue({
      msgInfoBody: [{ index: { fileUuid: 'voice-1' } }],
    });
    const getGroupPttUrl = vi.fn().mockResolvedValue('https://example.com/voice.silk');
    const core = {
      apis: {
        PacketApi: {
          pkt: {
            operation: { GetAiVoice: getAiVoice, GetGroupPttUrl: getGroupPttUrl },
          },
        },
      },
    };
    const action = new GetAiRecord(undefined as never, core as never);

    await expect(action._handle({ character: 'char-1', group_id: '123', text: '你好' }))
      .resolves.toBe('https://example.com/voice.silk');
    expect(getAiVoice).toHaveBeenCalledExactlyOnceWith(123, 'char-1', '你好', 1);
    expect(getGroupPttUrl).toHaveBeenCalledExactlyOnceWith(123, { fileUuid: 'voice-1' }, 10000);
  });

  test('send_group_ai_record captures real message id from own group voice', async () => {
    const registrations: Array<{ event: string; checker: (...args: any[]) => boolean; }> = [];
    const eventWrapper = {
      registerListen: vi.fn((event: string, checker: (...args: any[]) => boolean) => {
        registrations.push({ event, checker });
        return new Promise(() => undefined);
      }),
    };
    const getAiVoice = vi.fn().mockImplementation(async () => {
      const message = voiceMessage('voice-1');
      for (const { event, checker } of registrations) {
        if (event.endsWith('onAddSendMsg')) {
          checker(message);
        } else {
          checker([message]);
        }
      }
      return { msgInfoBody: [{ index: { fileUuid: 'voice-1' } }] };
    });
    const core = {
      selfInfo: { uin: '10001' },
      eventWrapper,
      context: { logger: { logWarn: vi.fn() } },
      apis: {
        PacketApi: {
          pkt: { operation: { GetAiVoice: getAiVoice } },
        },
      },
    };
    const action = new SendGroupAiRecord(undefined as never, core as never);

    const result = await action._handle({ character: 'char-1', group_id: '123', text: '你好' });
    expect(result.message_id).toBeGreaterThan(0);
    expect(eventWrapper.registerListen).toHaveBeenCalled();
  });

  test('send_group_ai_record falls back to 0 when receipt times out', async () => {
    vi.useFakeTimers();
    try {
      const eventWrapper = {
        registerListen: vi.fn(() => new Promise(() => undefined)),
      };
      const getAiVoice = vi.fn().mockResolvedValue({
        msgInfoBody: [{ index: { fileUuid: 'voice-2' } }],
      });
      const logWarn = vi.fn();
      const core = {
        selfInfo: { uin: '10001' },
        eventWrapper,
        context: { logger: { logWarn } },
        apis: {
          PacketApi: {
            pkt: { operation: { GetAiVoice: getAiVoice } },
          },
        },
      };
      const action = new SendGroupAiRecord(undefined as never, core as never);
      const pending = action._handle({ character: 'char-1', group_id: '123', text: '你好' });
      await vi.advanceTimersByTimeAsync(10000);
      await expect(pending).resolves.toEqual({ message_id: 0 });
      expect(logWarn).toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  test('AI voice lock rejects concurrent synthesis and releases after completion', async () => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const first = withAiVoiceLock(async () => {
      await gate;
      return 'first';
    });
    await expect(withAiVoiceLock(async () => 'second')).rejects.toThrow('AI语音正在生成中');
    release();
    await expect(first).resolves.toBe('first');
    await expect(withAiVoiceLock(async () => 'after')).resolves.toBe('after');
  });
});

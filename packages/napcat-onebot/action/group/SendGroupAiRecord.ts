import { ActionName } from '@/napcat-onebot/action/router';
import { GetPacketStatusDepends } from '@/napcat-onebot/action/packet/GetPacketStatus';
import { AIVoiceChatType } from 'napcat-core/packet/entities/aiChat';
import { Static, Type } from '@sinclair/typebox';
import { watchOwnGroupVoice, withAiVoiceLock } from './aiVoiceHelper';

const PayloadSchema = Type.Object({
  character: Type.String({ description: '角色ID' }),
  group_id: Type.String({ description: '群号' }),
  text: Type.String({ description: '语音文本内容' }),
});

type PayloadType = Static<typeof PayloadSchema>;

const ReturnSchema = Type.Object({
  message_id: Type.Number({ description: '消息ID' }),
}, { description: '发送结果' });

type ReturnType = Static<typeof ReturnSchema>;

export class SendGroupAiRecord extends GetPacketStatusDepends<PayloadType, ReturnType> {
  override actionName = ActionName.SendGroupAiRecord;
  override payloadSchema = PayloadSchema;
  override returnSchema = ReturnSchema;
  override actionSummary = '发送群 AI 语音';
  override actionDescription = '发送 AI 生成的语音到指定群聊';
  override actionTags = ['AI 扩展'];
  override payloadExample = {
    character: 'ai_char_1',
    group_id: '123456',
    text: '你好',
  };

  override returnExample = {};

  async _handle (payload: PayloadType) {
    return withAiVoiceLock(async () => {
      const watcher = watchOwnGroupVoice(this.core, payload.group_id);
      const rawRsp = await this.core.apis.PacketApi.pkt.operation.GetAiVoice(+payload.group_id, payload.character, payload.text, AIVoiceChatType.Sound);
      const index = rawRsp.msgInfoBody?.[0]?.index;
      if (!index?.fileUuid) {
        throw new Error('No voice data');
      }
      watcher.setTarget(index.fileUuid);
      const messageId = await watcher.waitForReceipt();
      if (messageId == null) {
        this.core.context?.logger?.logWarn?.('AI语音已生成，但未在超时时间内收到群语音消息回执，返回 message_id=0');
        return { message_id: 0 };
      }
      return { message_id: messageId };
    });
  }
}

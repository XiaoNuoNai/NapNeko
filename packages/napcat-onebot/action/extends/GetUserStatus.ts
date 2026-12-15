import { ActionName } from '@/napcat-onebot/action/router';
import { OneBotAction } from '@/napcat-onebot/action/OneBotAction';
import { Static, Type } from '@sinclair/typebox';

const PayloadSchema = Type.Object({
  user_id: Type.String({ description: 'QQ号' }),
});

type PayloadType = Static<typeof PayloadSchema>;

const ReturnSchema = Type.Object({
  status: Type.Number({ description: '在线状态' }),
  ext_status: Type.Number({ description: '扩展状态' }),
}, { description: '用户状态' });

type ReturnType = Static<typeof ReturnSchema>;

export class GetUserStatus extends OneBotAction<PayloadType, ReturnType> {
  override actionName = ActionName.GetUserStatus;
  override payloadSchema = PayloadSchema;
  override returnSchema = ReturnSchema;
  override actionSummary = '获取用户在线状态';
  override actionTags = ['系统扩展'];
  override payloadExample = {
    user_id: '123456789',
  };

  override returnExample = {
    status: 10,
    ext_status: 0,
  };

  async _handle (payload: PayloadType) {
    try {
      const data = await this.core.apis.UserApi.getUserDetailInfoByUin(payload.user_id.toString());
      const status = data?.detail?.simpleInfo?.status;
      if (status) {
        return {
          status: Number(status.status ?? 0),
          ext_status: Number(status.extStatus ?? 0),
        };
      }
    } catch (e) {
      this.core.context?.logger?.logWarn?.('获取用户状态原生接口失败，尝试协议回退:', e);
    }
    if (this.core.apis.PacketApi?.packetStatus) {
      const res = await this.core.apis.PacketApi.pkt.operation.GetStrangerStatus(+payload.user_id);
      if (res) {
        return res;
      }
    }
    throw new Error('无法获取用户状态');
  }
}

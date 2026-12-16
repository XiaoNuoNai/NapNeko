import type { NodeIKernelGroupService } from '../services/NodeIKernelGroupService';

type AIVoiceService = Pick<NodeIKernelGroupService, 'listAllAIVoice'>;

export interface NativeAIVoiceItem {
  voiceId: string;
  displayName: string;
  exampleUrl: string;
}

export interface NativeAIVoiceCategory {
  categoryName: string;
  voiceList: NativeAIVoiceItem[];
}

interface ListAllAIVoiceResponse {
  errCode?: number;
  errMsg?: string;
  rsp?: {
    voiceMap?: NativeAIVoiceCategory[];
  };
}

function withTimeout<T> (promise: Promise<T>, operation: string, timeoutMs = 10000): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`${operation}超时，请稍后重试`)), timeoutMs);
    promise.then(resolve, reject).finally(() => clearTimeout(timer));
  });
}

export async function listAllAIVoicesNative (
  service: AIVoiceService,
  groupCode: string,
  chatType: number
): Promise<NativeAIVoiceCategory[]> {
  if (!groupCode) {
    throw new Error('Invalid group_id');
  }
  const response = await withTimeout(
    service.listAllAIVoice({ groupCode: String(groupCode), chatType }) as Promise<ListAllAIVoiceResponse>,
    '获取AI语音角色列表'
  );
  if (!response || response.errCode !== 0) {
    throw new Error(`获取AI语音角色列表失败: ${response?.errMsg || response?.errCode}`);
  }
  const voiceMap = response.rsp?.voiceMap;
  if (!Array.isArray(voiceMap)) {
    throw new Error('获取AI语音角色列表失败: 响应格式异常');
  }
  return voiceMap;
}

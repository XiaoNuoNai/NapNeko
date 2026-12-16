// StreamBasic must be evaluated before OneBotAction because of their circular import.
import '../napcat-onebot/action/stream/StreamBasic';
import { describe, expect, test, vi } from 'vitest';
import { FileNapCatOneBotUUID } from '../napcat-common/src/file-uuid';
import { GetAiCharacters } from '../napcat-onebot/action/extends/GetAiCharacters';
import { GetUserStatus } from '../napcat-onebot/action/extends/GetUserStatus';
import { MoveGroupFile } from '../napcat-onebot/action/extends/MoveGroupFile';
import { RenameGroupFile } from '../napcat-onebot/action/extends/RenameGroupFile';
import { TransGroupFile } from '../napcat-onebot/action/extends/TransGroupFile';
import { moveGroupFileNative, renameGroupFileNative, resolveGroupFileTarget } from '../napcat-core/helper/group-file';
import { listAllAIVoicesNative } from '../napcat-core/helper/ai-voice';

function groupFileId (fileId = 'file-1', busId = 7): string {
  return FileNapCatOneBotUUID.encodeGroupFile(
    { chatType: 2, peerUid: '123' },
    { fileModelId: 'model-1', fileId, busId }
  );
}

describe('native action migration', () => {
  test('trans_group_file uses native GroupApi without requiring packet status', async () => {
    const transGroupFile = vi.fn().mockResolvedValue({
      transGroupFileResult: { result: { retCode: 0, retMsg: '' } },
    });
    const core = { apis: { GroupApi: { transGroupFile } } };
    const action = new TransGroupFile(undefined as never, core as never);

    await expect(action._handle({ group_id: '123', file_id: groupFileId() }))
      .resolves.toEqual({ ok: true });
    expect(transGroupFile).toHaveBeenCalledExactlyOnceWith('123', 'file-1');
  });

  test('move_group_file prefers native GroupApi and preserves payload', async () => {
    const moveGroupFile = vi.fn().mockResolvedValue({ result: 0 });
    const core = { apis: { GroupApi: { moveGroupFile } } };
    const action = new MoveGroupFile(undefined as never, core as never);

    await expect(action._handle({
      group_id: '123',
      file_id: groupFileId(),
      current_parent_directory: '/cur',
      target_parent_directory: '/dst',
    })).resolves.toEqual({ ok: true });
    expect(moveGroupFile).toHaveBeenCalledExactlyOnceWith('123', 'file-1', '/cur', '/dst', 7);
  });

  test('rename_group_file prefers native GroupApi and preserves payload', async () => {
    const renameGroupFile = vi.fn().mockResolvedValue({ result: 0 });
    const core = { apis: { GroupApi: { renameGroupFile } } };
    const action = new RenameGroupFile(undefined as never, core as never);

    await expect(action._handle({
      group_id: '123',
      file_id: groupFileId(),
      current_parent_directory: '/cur',
      new_name: 'new.jpg',
    })).resolves.toEqual({ ok: true });
    expect(renameGroupFile).toHaveBeenCalledExactlyOnceWith('123', 'file-1', '/cur', 'new.jpg', 7);
  });

  test('get_ai_characters uses native listAllAIVoice and maps response fields', async () => {
    const listAllAIVoices = vi.fn().mockResolvedValue([
      {
        categoryName: '推荐',
        voiceList: [
          {
            voiceId: 'voice-1',
            displayName: '角色一',
            exampleUrl: 'https://example.com/voice.wav',
          },
        ],
      },
    ]);
    const core = { apis: { GroupApi: { listAllAIVoices } } };
    const action = new GetAiCharacters(undefined as never, core as never);

    await expect(action._handle({ group_id: '123', chat_type: '1' })).resolves.toEqual([
      {
        type: '推荐',
        characters: [
          {
            character_id: 'voice-1',
            character_name: '角色一',
            preview_url: 'https://example.com/voice.wav',
          },
        ],
      },
    ]);
    expect(listAllAIVoices).toHaveBeenCalledExactlyOnceWith('123', 1);
  });

  test('listAllAIVoicesNative validates native response', async () => {
    const service = {
      listAllAIVoice: vi.fn().mockResolvedValue({
        errCode: 0,
        rsp: { voiceMap: [{ categoryName: '古风', voiceList: [] }] },
      }),
    };

    await expect(listAllAIVoicesNative(service as never, '123', 1)).resolves.toEqual([
      { categoryName: '古风', voiceList: [] },
    ]);
    expect(service.listAllAIVoice).toHaveBeenCalledExactlyOnceWith({ groupCode: '123', chatType: 1 });

    service.listAllAIVoice.mockResolvedValueOnce({ errCode: 2, errMsg: 'system error!' });
    await expect(listAllAIVoicesNative(service as never, '123', 1)).rejects.toThrow('system error!');
  });

  test('get_user_status uses native profile status', async () => {
    const getUserDetailInfoByUin = vi.fn().mockResolvedValue({
      detail: { simpleInfo: { status: { status: 10, extStatus: 1028 } } },
    });
    const core = { apis: { UserApi: { getUserDetailInfoByUin } } };
    const action = new GetUserStatus(undefined as never, core as never);

    await expect(action._handle({ user_id: '10001' }))
      .resolves.toEqual({ status: 10, ext_status: 1028 });
    expect(getUserDetailInfoByUin).toHaveBeenCalledExactlyOnceWith('10001');
  });

  test('group file native helpers resolve busId from getGroupFileInfo when needed', async () => {
    const service = {
      getGroupFileInfo: vi.fn().mockResolvedValue({
        result: 0,
        groupFileInfoResult: {
          retCode: 0,
          fileInfo: { fileId: 'file-2', busId: 9 },
        },
      }),
      moveGroupFile: vi.fn().mockResolvedValue({
        result: 0,
        moveGroupFileResult: { result: { retCode: 0 } },
      }),
      renameGroupFile: vi.fn().mockResolvedValue({
        result: 0,
        renameGroupFileResult: { result: { retCode: 0 } },
      }),
    };

    await expect(resolveGroupFileTarget(service as never, '123', 'file-2'))
      .resolves.toEqual({ fileId: 'file-2', busId: 9 });
    await expect(moveGroupFileNative(service as never, '123', 'file-2', '/cur', '/dst'))
      .resolves.toMatchObject({ result: 0 });
    expect(service.moveGroupFile).toHaveBeenCalledExactlyOnceWith('123', [9], ['file-2'], '/cur', '/dst');
    await expect(renameGroupFileNative(service as never, '123', 'file-2', '/cur', 'new.jpg'))
      .resolves.toMatchObject({ result: 0 });
    expect(service.renameGroupFile).toHaveBeenCalledExactlyOnceWith('123', 9, 'file-2', '/cur', 'new.jpg');
  });
});

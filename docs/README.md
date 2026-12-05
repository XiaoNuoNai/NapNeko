# NapCat 文档

[NapCat](https://github.com/XiaoNuoNai/NapNeko) 的文档站点，使用 VitePress 构建。

- 在线文档：https://xiaonuonai.github.io/NapNeko/
- 文档源码：本仓库 `docs/src/`
- 归档来源：`lingyezhixing/NapCatDocs`（2026-10-30 最终快照）
- 开发环境：Node.js 20+、pnpm 9+

```bash
cd docs
pnpm install --frozen-lockfile
pnpm docs:dev
```

提交前运行：

```bash
cd docs
pnpm docs:build
```

部署由 `.github/workflows/deploy-docs.yml` 负责。GitHub Pages 需要在仓库 `Settings → Pages` 中选择 `GitHub Actions` 作为发布源。

鸣谢 [Karin](https://github.com/KarinJS/Karin)。

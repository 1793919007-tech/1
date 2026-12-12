GitHub Actions 注入方案 —— 手机全程操作
==========================================

【仓库里需要放这 4 样（保持目录结构）】

  .github/workflows/inject.yml    工作流（200 行，粘贴即可）
  fix_ipa.py                      改包脚本（已实测通过）
  SyceeFull.dylib                 完整版外挂 557KB（带 ImGui 菜单）
  SyceeZ.dylib                    精简版 84KB（备用）

【手机上的操作步骤】

1. 打开 github.com，登录（没有就注册一个，邮箱即可）
2. 右上角 + → New repository
     名字随便，比如 wangzhe
     选 Public（Private 的 Actions 每月只有 2000 分钟，Public 免费）
     点 Create repository
3. 进仓库 → Add file → Create new file
     文件名框里输入：.github/workflows/inject.yml
     （斜杠会自动建目录，这是手机上唯一能建目录的办法）
     把 inject.yml 的内容整个粘贴进去
     点 Commit changes
4. 回到仓库首页 → Add file → Upload files
     上传 SyceeFull.dylib 和 fix_ipa.py
     点 Commit changes
5. 点顶部 Actions 标签
     左边选「王者包注入」→ 右边 Run workflow
     填 ipa_url（GG 包的直链，必须是 http/https 开头）
     keep_gg 不勾（默认会摘掉 GG 的 cimgui）
     点 Run workflow
6. 等 15~25 分钟（下载 2.7GB + 改包 + 分卷）
7. 跑完后点进去，页面底部 Artifacts → 下载 injected-ipa
     得到 output-ipa.z01 / .z02 / .zip 几个文件
8. 用 iOS 的「解压专家」或「iZip」打开 output-ipa.zip
     它会自动把分卷合并回 output.ipa（约 2.7GB）
9. 把 output.ipa 传万能签
     ★ 只勾「签名」，其他注入选项全部不勾 ★
     签完下载安装

【怎么拿 GG 包的直链】

  在 iosgg.cc 页面里点「下载」，弹出下载时（Safari 的下载管理里）
  长按那个下载项 → 拷贝地址
  拿到的是 d.iosgg.cc 开头的链接，直接填进 ipa_url

  如果拷贝不到，用 Safari 打开网页后：
  分享 → 添加到主屏幕 → 从这个快捷方式进 → 再点下载
  下载中的条目在 Safari 的「下载」列表里，长按能拷链接

【为什么要绕这一圈】

  万能签的「添加第三方库」对超过 65KB 的 dylib 会写成全零文件，
  dyld 报 file does not start with MH_MAGIC[_64]: 0x00000000 0x00000000。
  我们试了 8 种形态全部失败（dylib/framework/纯C/各种体积）。

  所以改成：在 GitHub 上把 LC_LOAD_DYLIB 直接写进主二进制，
  再把 dylib 放进 Frameworks/。产出的包结构完整、签名平台只负责签名，
  不碰内容就不可能再写坏。

【fix_ipa.py 实测结果】

  输入假包 24KB（smoba + UnityFramework）
  输出 33KB
  smoba 依赖从 3 条变 4 条，新增 @executable_path/Frameworks/SyceeFull.dylib
  UnityFramework 同样注入
  Frameworks/SyceeFull.dylib 落位正确，install_name 匹配
  带 cimgui 的包也测过，能正确摘掉那条依赖

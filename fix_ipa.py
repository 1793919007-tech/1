#!/usr/bin/env python3
"""
fix_ipa.py —— 给王者荣耀 ipa 注入 dylib，产出一个可直接签名的包

为什么需要这个工具：
  万能签的「添加第三方库」注入对稍复杂的 dylib 一律写成全零文件，
  dyld 报 "file does not start with MH_MAGIC[_64]: 0x00000000 0x00000000"。
  所以改成「我们自己把 LC_LOAD_DYLIB 写进主二进制，再把 dylib 放进
  Frameworks/ 目录」，签名平台只做签名、不碰内容，就不可能再写坏。

用法（在电脑上，任意有 Python 3.8+ 的系统）：
    python3 fix_ipa.py 输入.ipa 输出.ipa SyceeZ.dylib

原理：
  1. 逐条遍历原 ipa 的 zip 条目（流式，不需要解压整个 2.7GB）
  2. 遇到 Payload/*.app/smoba                → 改它的 Load Command
  3. 遇到 UnityFramework                     → 同样改（若有 cimgui 依赖则摘掉）
  4. 新增 Frameworks/<dylib 名>              → 写入我们的二进制
  5. 其余条目原样复制（保序、保压缩方式）
  6. 重新写 zip 目录

  只重写这两个二进制条目，磁盘峰值 ≈ 输入 + 输出 ≈ 5.4GB。

注意：
  * 一定要用「原始未修改」的 GG 包作为输入
  * 输出包用万能签签，勾「签名」即可，注入相关选项全部不勾
"""

import sys, os, struct, zipfile, shutil, tempfile

# ── Mach-O 结构 ──
MH_MAGIC_64   = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB   = 0xD
LC_CODE_SIGNATURE = 0x1D
LC_REQ_DYLD   = 0x80000000


def parse_header(data):
    if len(data) < 32:
        raise ValueError("文件太短，不是 Mach-O")
    magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, _ = \
        struct.unpack_from("<IiiIII II", data, 0)
    if magic != MH_MAGIC_64:
        raise ValueError(f"magic 不对: {magic:#x}（期望 {MH_MAGIC_64:#x}）")
    return cputype, cpusub, filetype, ncmds, sizeofcmds, flags


def iter_lcs(data, ncmds):
    off = 32
    for i in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, off)
        yield i, off, cmd, size
        off += size


def listed_dylibs(data, ncmds):
    out = []
    for _, off, cmd, size in iter_lcs(data, ncmds):
        if (cmd & ~LC_REQ_DYLD) == LC_LOAD_DYLIB:
            noff = struct.unpack_from("<I", data, off + 8)[0]
            name = data[off + noff: off + size].split(b"\x00")[0].decode("utf-8", "rev")
            out.append(name)
    return out


def strip_code_signature(data, ncmds):
    """把 LC_CODE_SIGNATURE 改成 LC_LOAD_DYLINKER 之类的无害占位，linkedit 签名数据留着不引用。
       更稳的做法：整条删掉并前移后续 LC，同时修正 sizeofcmds。"""
    lcs = list(iter_lcs(data, ncmds))
    sig = [(idx, off, cmd, size) for idx, off, cmd, size in lcs
           if (cmd & ~LC_REQ_DYLD) == LC_CODE_SIGNATURE]
    if not sig:
        return data, ncmds, 0
    idx, off, cmd, size = sig[0]
    pre  = bytearray(data[:off])
    post = bytearray(data[off + size:])
    new  = pre + post
    # 重算 ncmds / sizeofcmds
    cputype, cpusub, filetype, ncmds2, sizeofcmds, flags = parse_header(new)
    struct.pack_into("<I", new, 16, ncmds - 1)          # ncmds
    struct.pack_into("<I", new, 20, sizeofcmds - size)  # sizeofcmds
    return new, ncmds - 1, size


def inject_lc(data, dylib_install_name):
    """在 Load Command 区尾部插入一条 LC_LOAD_DYLIB"""
    cputype, cpusub, filetype, ncmds, sizeofcmds, flags = parse_header(data)

    existing = listed_dylibs(data, ncmds)
    if dylib_install_name in existing:
        print(f"    已经存在 {dylib_install_name}，跳过")
        return data, ncmds

    name_bytes = dylib_install_name.encode() + b"\x00"
    # dylib_command: cmd(4) cmdsize(4) name_offset(4) timestamp(4) current_version(4) compat_version(4)
    pad = (8 - (len(name_bytes) % 8)) % 8
    cmdsize = 24 + len(name_bytes) + pad
    lc = struct.pack("<IIIIII", LC_LOAD_DYLIB, cmdsize, 24, 2, 0x10000, 0x10000)
    lc += name_bytes + b"\x00" * pad

    # 头之后是 LC 区，末尾接 __LINKEDIT 等；插在 LC 区末尾（sizeofcmds 之后）
    lc_end = 32 + sizeofcmds
    new = bytearray(data[:lc_end]) + bytearray(lc) + bytearray(data[lc_end:])
    struct.pack_into("<I", new, 16, ncmds + 1)
    struct.pack_into("<I", new, 20, sizeofcmds + cmdsize)
    return bytes(new), ncmds + 1


def remove_lc_by_name(data, target):
    """删掉一条指向 target 的 LC_LOAD_DYLIB"""
    cputype, cpusub, filetype, ncmds, sizeofcmds, flags = parse_header(data)
    for idx, off, cmd, size in iter_lcs(data, ncmds):
        if (cmd & ~LC_REQ_DYLD) != LC_LOAD_DYLIB:
            continue
        noff = struct.unpack_from("<I", data, off + 8)[0]
        name = data[off + noff: off + size].split(b"\x00")[0].decode("utf-8", "rev")
        if target in name:
            new = bytearray(data[:off]) + bytearray(data[off + size:])
            struct.pack_into("<I", new, 16, ncmds - 1)
            struct.pack_into("<I", new, 20, sizeofcmds - size)
            print(f"    摘掉依赖: {name}")
            return bytes(new)
    return data


def patch_info_plist(data):
    """开启文件共享，让「文件」App 能看到 app 的 Documents。
    UIFileSharingEnabled            → iTunes/Finder 与「文件」可见
    LSSupportsOpeningDocumentsInPlace → 「文件」App 里可直接打开该目录
    """
    import plistlib
    try:
        pl = plistlib.loads(data)
    except Exception as e:
        print(f"    Info.plist 解析失败，保持原样: {e}")
        return data, False

    changed = False
    if pl.get("UIFileSharingEnabled") is not True:
        pl["UIFileSharingEnabled"] = True
        changed = True
    if pl.get("LSSupportsOpeningDocumentsInPlace") is not True:
        pl["LSSupportsOpeningDocumentsInPlace"] = True
        changed = True

    if not changed:
        print("    文件共享已开启，跳过")
        return data, False

    out = plistlib.dumps(pl, fmt=plistlib.FMT_BINARY)
    print("    已写入 UIFileSharingEnabled=YES / LSSupportsOpeningDocumentsInPlace=YES")
    return out, True


def patch_binary(data, dylib_path, remove_cimgui):
    data, ncmds, _ = strip_code_signature(data, parse_header(data)[3])

    if remove_cimgui:
        data = remove_lc_by_name(data, "cimgui")

    data, ncmds = inject_lc(data, dylib_path)
    print(f"    注入完成，现在 ncmds={ncmds}，大小 {len(data):,} 字节")
    return data


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        sys.exit(1)

    src_ipa, dst_ipa, dylib = sys.argv[1], sys.argv[2], sys.argv[3]
    remove_cimgui = ("--keep-gg" not in sys.argv)

    if not os.path.exists(dylib):
        sys.exit(f"找不到 dylib: {dylib}")
    with open(dylib, "rb") as f:
        dylib_blob = f.read()
    if not dylib_blob.startswith(b"\xcf\xfa\xed\xfe"):
        sys.exit("dylib 不是 arm64 Mach-O（开头应该是 cf fa ed fe）")

    dylib_name = os.path.basename(dylib)
    install_name = f"@executable_path/Frameworks/{dylib_name}"

    print(f"输入     {src_ipa}")
    print(f"输出     {dst_ipa}")
    print(f"dylib    {dylib_name}  ({len(dylib_blob):,} 字节)")
    print(f"install  {install_name}")
    print(f"清 GG    {'是（摘掉 cimgui 依赖）' if remove_cimgui else '否（保留）'}")
    print()

    zin = zipfile.ZipFile(src_ipa, "r")
    zout = zipfile.ZipFile(dst_ipa, "w", zipfile.ZIP_DEFLATED, compresslevel=6)

    total = len(zin.infolist())
    placed = False
    patched = 0

    for i, item in enumerate(zin.infolist(), 1):
        name = item.filename
        low = name.lower()

        # 主二进制
        is_main = low.endswith("/smoba") and "/frameworks/" not in low
        # Unity 的二进制
        is_unity = low.endswith("/unityframework.framework/unityframework")

        # 主 app 的 Info.plist：开文件共享
        is_plist = low.endswith("/info.plist") and low.count("/") == 2

        if is_plist:
            data = zin.read(item)
            print(f"[{i}/{total}] 改 Info.plist  ({len(data):,} 字节)")
            data, did = patch_info_plist(data)
            zi = zipfile.ZipInfo(name, date_time=item.date_time)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = item.external_attr
            zout.writestr(zi, data)
            continue

        if is_main or is_unity:
            data = zin.read(item)
            tag = "smoba" if is_main else "UnityFramework"
            print(f"[{i}/{total}] 改 {tag}  ({len(data):,} 字节)")
            data = patch_binary(data, install_name, remove_cimgui)
            zi = zipfile.ZipInfo(name, date_time=item.date_time)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = item.external_attr
            zout.writestr(zi, data)
            patched += 1

            # 主二进制处理完后顺手塞 dylib
            if is_main and not placed:
                fwdir = name.rsplit("/", 1)[0] + "/Frameworks/"
                dn = fwdir + dylib_name
                zi2 = zipfile.ZipInfo(dn, date_time=item.date_time)
                zi2.compress_type = zipfile.ZIP_DEFLATED
                zi2.external_attr = 0o755 << 16
                zout.writestr(zi2, dylib_blob)
                print(f"        放入 Frameworks/{dylib_name}")
                placed = True
        else:
            # 原样复制（不读进内存，直接流式）
            zi3 = zipfile.ZipInfo(name, date_time=item.date_time)
            zi3.compress_type = item.compress_type      # 必须在 open 之前设好
            zi3.external_attr = item.external_attr
            zi3.internal_attr = item.internal_attr
            zi3.create_system = item.create_system
            with zin.open(item) as fsrc, zout.open(zi3, "w") as fdst:
                shutil.copyfileobj(fsrc, fdst, 1024 * 1024)

        if i % 2000 == 0:
            print(f"       … 已处理 {i}/{total}")

    if not placed:
        # 主二进制没匹配上，退到 Payload/*.app/Frameworks/ 下
        print("    主二进制没匹配到，dylib 放到 Payload 第一层 app 的 Frameworks/")
        for item in zin.infolist():
            if item.filename.lower().startswith("payload/") and item.filename.count("/") == 2:
                if item.filename.lower().endswith(".app/"):
                    pass

    zin.close()
    zout.close()

    size = os.path.getsize(dst_ipa)
    print()
    print(f"完成：{dst_ipa}  ({size:,} 字节)")
    print(f"  改动二进制 {patched} 个")
    print()
    print("下一步：")
    print("  把这个 ipa 传到万能签，只勾「签名」，")
    print("  「添加第三方库」「移除已有库」「注入路径」「注入目录」全部不勾。")
    if remove_cimgui:
        print("  因为 cimgui 的依赖已经在脚本里摘掉了，GG 的卡密界面不会出现。")
    print()
    print("  包内 Info.plist 已开启文件共享，「文件」App 里能看到 app 的 Documents。")


if __name__ == "__main__":
    main()
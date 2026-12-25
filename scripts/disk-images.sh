#!/usr/bin/env bash
# Makes disk images of one tree of files with the programs that make them on
# real computers, without root: one image for each file system and form that
# this tool reads. The checks with real programs scan them, and the packed
# images of the unit tests (src/archive/disk/tests/images.rs) were made with it.
#
#   scripts/disk-images.sh <new folder> [<files in the largest folder>]
#
# Into the folder go `tree` (the files), one image for each form, and `made`
# with the names of the images. A form whose program is not there is left out.
set -euo pipefail

out=${1:?usage: disk-images.sh <new folder> [<files in the largest folder>]}
many=${2:-200}
mkdir "$out"
out=$(cd "$out" && pwd)
tree=$out/tree
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1700000000
have() { command -v "$1" > /dev/null 2>&1; }
made() { [[ -s $out/$1 ]] && echo "$1" >> "$out/made"; }
: > "$out/made"

# ------------------------------------------------------------------ the tree
# The bytes of the key are filler.
key=$(printf '\0\0\0\013ssh-ed25519\0\0\0 ' | cat - <(head -c 32 /dev/zero | tr '\0' '3') | base64 -w0)
mkdir -p "$tree"/{etc/ssh,"Long names",many,large,a/b/c/d/e/f/g/h/i/j}
echo "ssh-ed25519 $key test@host" > "$tree/etc/ssh/id.pub"
printf 'Port 22\nCiphers aes256-ctr,3des-cbc\nMACs hmac-md5\n' > "$tree/etc/ssh/sshd_config"
cp "$tree/etc/ssh/id.pub" "$tree/Long names/A key with spaces in its name.pub"
cp "$tree/etc/ssh/id.pub" "$tree/a/b/c/d/e/f/g/h/i/j/deep.pub"
: > "$tree/empty"
for n in $(seq 1001 $((1000 + many))); do echo "file $n" > "$tree/many/file-$n.txt"; done
# Every line has a number, so a block at the wrong place shows. It is so large
# that its list of blocks has two levels where a block has 1024 bytes. The key
# is found only when the end of the file is read.
{ seq -f '%0999.0f' 1 300; cat "$tree/etc/ssh/id.pub"; } > "$tree/large/lines.txt"
# Only its first and its last bytes take room.
echo first > "$tree/large/holes"
truncate -s 200000 "$tree/large/holes"
echo last >> "$tree/large/holes"
find "$tree" -exec touch -d @"$SOURCE_DATE_EPOCH" {} +

# ------------------------------------------------------------- ext2, ext3, 4
ext() { # <name> <size> <options>
    local name=$1 size=$2; shift 2
    have mke2fs || return 0
    mke2fs -q -F -d "$tree" "$@" "$out/$name" "$size" > /dev/null 2>&1 && made "$name" ||
        rm -f "$out/$name"
}
ext ext2-first.img 2m -t ext2 -E revision=0 -b 1024
ext ext2.img 2m -t ext2 -b 1024
ext ext3.img 8m -t ext3 -b 1024 -J size=1
ext ext4.img 4m -t ext4 -b 1024 -O ^has_journal
ext ext4-inline.img 4m -t ext4 -b 4096 -O ^has_journal,inline_data -I 256
ext ext4-groups.img 24m -t ext4 -b 1024 -g 1024 -O ^has_journal,^resize_inode,meta_bg,64bit

# ------------------------------------------------------------------- FAT
fat() { # <name> <blocks of 1024 bytes> <options>
    local name=$1 size=$2; shift 2
    have mkfs.vfat && have mcopy || return 0
    mkfs.vfat -C -i 12345678 "$@" "$out/$name" "$size" > /dev/null &&
        MTOOLS_SKIP_CHECK=1 mcopy -s -m -i "$out/$name" "$tree"/* :: && made "$name" ||
        rm -f "$out/$name"
}
fat fat12.img 1440 -F 12
fat fat16.img 4200 -F 16 -s 1 -r 512
fat fat32.img 34000 -F 32 -s 1

# ------------------------------------------------------------------- NTFS
# It is filled through the driver for Linux, in a space of its own that needs
# no root. A file that grows by turns with others lies in many parts, and the
# list of their places does not fit into one record.
ntfs() { # <name> <size> <bytes in a cluster>
    have mkntfs && have ntfs-3g && have unshare || return 0
    truncate -s "$2" "$out/$1"
    mkntfs -F -Q -q -c "$3" -L test "$out/$1" > /dev/null 2>&1
    mkdir -p "$out/mount"
    unshare --user --map-root-user --map-auto --mount bash -euc '
        ntfs-3g -o streams_interface=windows,compression "$1" "$2" 2> /dev/null
        cp -a "$3"/. "$2"/
        ln "$2/etc/ssh/id.pub" "$2/etc/ssh/linked.pub"
        ln -s id.pub "$2/etc/ssh/symbolic.crt"
        cat "$3/etc/ssh/id.pub" > "$2/empty:stream.pub"
        for n in $(seq 1001 1400); do
            seq -f "%04095.0f" $n $n >> "$2/large/in-parts.txt"
            head -c 4096 /dev/zero >> "$2/large/between"
        done
        cat "$3/etc/ssh/id.pub" >> "$2/large/in-parts.txt"
        rm "$2/large/between"
        # Whatever is written into a folder with this mark is compressed.
        if command -v setfattr > /dev/null; then
            mkdir "$2/packed"
            setfattr -n system.ntfs_attrib -v 0x00080000 "$2/packed"
            cp "$3/large/lines.txt" "$2/packed/"
        fi
        umount "$2"' - "$out/$1" "$out/mount" "$tree" && made "$1" || rm -f "$out/$1"
    rmdir "$out/mount" 2> /dev/null || true
}
ntfs ntfs.img 8M 4096
ntfs ntfs-small.img 8M 512

# ------------------------------------------------------------ ISO 9660, UDF
iso() { # <name> <options>
    local name=$1; shift
    have genisoimage || return 0
    genisoimage -quiet "$@" -o "$out/$name" "$tree" 2> /dev/null && made "$name" ||
        rm -f "$out/$name"
}
iso rockridge.iso -R
iso joliet.iso -J -l -D
iso both.iso -R -J -V BOTH
have xorrisofs && xorrisofs -quiet -R -J -o "$out/xorriso.iso" "$tree" 2> /dev/null &&
    made xorriso.iso

# ---------------------------------------------------------------- SquashFS
squash() { # <name> <options>
    local name=$1; shift
    have mksquashfs || return 0
    mksquashfs "$tree" "$out/$name" -quiet -no-progress -all-root "$@" > /dev/null 2>&1 &&
        made "$name" || rm -f "$out/$name"
}
squash gzip.squashfs -comp gzip
squash zstd.squashfs -comp zstd -b 65536
squash plain.squashfs -noI -noD -noF -no-fragments -b 4096

# ------------------------------------------------------ disks with partitions
# <name> <sfdisk table> <image> <first sector of its partition> ...
disk() {
    local name=$1 table=$2; shift 2
    have sfdisk || return 0
    truncate -s 40M "$out/$name"
    printf '%s\n' "$table" | sfdisk -q "$out/$name" > /dev/null
    while [[ $# -gt 0 ]]; do
        [[ -s $out/$1 ]] || { rm -f "$out/$name"; return 0; }
        dd if="$out/$1" of="$out/$name" bs=512 seek="$2" conv=notrunc status=none
        shift 2
    done
    made "$name"
}
disk mbr.img 'label: dos
start=63, size=8400, type=6
start=16384, size=40000, type=5
start=18432, size=4096, type=83
start=24576, size=4096, type=83' fat16.img 63 ext2.img 18432 ext2-first.img 24576
disk gpt.img 'label: gpt
start=2048, size=32768, type=E3C9E316-0B5C-4DB8-817D-F92DF00215AE
start=34816, size=16384, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7
start=51200, size=16384, type=L' ntfs.img 34816 ext4.img 51200

# ---------------------------------------------------- a disk in another form
form() { # <name> <options of qemu-img convert>
    local name=$1; shift
    have qemu-img && [[ -s $out/mbr.img ]] || return 0
    qemu-img convert -f raw "$@" "$out/mbr.img" "$out/$name" > /dev/null 2>&1 &&
        made "$name" || rm -f "$out/$name"
}
form plain.qcow2 -O qcow2
form zlib.qcow2 -O qcow2 -c
form zstd.qcow2 -O qcow2 -c -o compression_type=zstd
form version2.qcow2 -O qcow2 -o compat=0.10,cluster_size=4096
form grows.vhd -O vpc -o subformat=dynamic
form fixed.vhd -O vpc -o subformat=fixed
form grows.vmdk -O vmdk
form stream.vmdk -O vmdk -o subformat=streamOptimized
sed -i '/^$/d' "$out/made"

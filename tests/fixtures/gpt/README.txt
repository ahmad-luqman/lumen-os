#719: first34.bin is real GPT fdisk output: sgdisk 1.0.10 (Alpine 3.21, amd64, in Docker), recorded by the lead on 2026-12-10 with (partition 2's GUID is asymmetric, so a mixed-endian bug changes its text):
truncate -s 16M disk.img
sgdisk --clear --disk-guid=01234567-89ab-cdef-0123-456789abcdef \
  --new=1:2048:8191 --typecode=1:8300 --change-name=1:first \
  --partition-guid=1:11111111-2222-3333-4444-555555555555 \
  --new=2:8192:14335 --typecode=2:8300 --change-name=2:second \
  --partition-guid=2:fedcba98-7654-3210-0123-456789abcdef disk.img
dd if=disk.img of=first34.bin bs=512 count=34
Re-record: docker run --rm --platform linux/amd64 -v "$PWD":/w -w /w alpine:3.21 sh -c 'apk add -q sgdisk && <the commands above>'

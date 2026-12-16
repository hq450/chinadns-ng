# Changelog

## 2026.12.16
- Expand custom user rule group capacity from 6 (`TAG__USER=2..7`) to 20 (`TAG__USER=2..21`), widening DNL `tag` bit-field to 5 bits (`NAMEADDR_BIT=27`) and `proxy_group_mask` to `u32`.

## 2026.12.15
- Fix SOCKS5 UDP ASSOCIATE session lifecycle: queue pending UDP queries during handshake, keep the TCP control channel alive per RFC 1928, and tear down immediately on proxy EOF/restart.

## 2026.12.07
- Queue DNS queries during SOCKS TCP setup so the first lookup succeeds on a new or renewed session.

## 2026.01.29
- Harden session lifecycle handling and add orphan cleanup to prevent long-term growth.
- Fix memory leaks and add conditional shrinking for over-allocated hashmaps.
- Expand memory report stats and allow compile-time disabling of mem-report.
- Improve TCP client connection handling (limits and idle timeout enforcement).

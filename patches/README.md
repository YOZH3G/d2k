# Звонки Telegram на Keenetic

В `main` форка [YOZH3G/d2k](https://github.com/YOZH3G/d2k) исправление уже применено. [Копия патча](d2k-telegram-calls.patch) предназначена для чистой версии [necronicle/d2k 94044a9](https://github.com/necronicle/d2k/commit/94044a98ffe24eb43503851edaa6bfe534263136). Повторно применять её в форке не нужно.

D2K распознаёт STUN внутри 24-байтовой обёртки Telegram на UDP-портах 596–599. Если запросы остаются без ответа даже при смене ID, D2K проверяет следующий запрос в том же соединении. Поздние пакеты обрабатываются при наличии iptables и xt_u32. Изменение экспериментальное. Прямые P2P-звонки и групповые чаты отдельно не проверялись.

## Установка из исходников

1. На Keenetic с Entware выполните `uname -m` и `opkg print-architecture`. Для `aarch64` выберите `arm64`, для `armv7l` — `arm`, для `mipselsf` — `mipsel`. Перед обновлением сохраните настройки и рабочую сборку.
2. На компьютере с Linux x86-64 подготовьте Git, Make, Perl, Python 3, Node.js, binutils, file и Zig 0.16.0 в PATH. Для mips64el нужен Zig 0.14.1. В примере замените архитектуру, адрес и SSH-порт своими.

```sh
git clone --branch main --depth 1 https://github.com/YOZH3G/d2k.git d2k-tg
cd d2k-tg
export ARCHES=arm64
export RELEASE_ID="tg-$(git rev-parse --short HEAD)"
sh scripts/build-router.sh &&
sh scripts/package-release.sh builds dist &&
scp -O -P 222 "dist/d2k-$ARCHES.tar.gz" root@192.168.1.1:/tmp/d2k-tg.tar.gz
```

3. В SSH-сеансе Entware на роутере установите собранный архив. Режим `D2K_LOCAL` не проверяет подпись выпуска, поэтому используйте собственную сборку. Обычная сетевая установка загружает выпуск основного проекта, в котором этого патча может не быть.

```sh
dir=$(mktemp -d /tmp/d2k-tg.XXXXXX) &&
tar -xzf /tmp/d2k-tg.tar.gz -C "$dir" &&
D2K_LOCAL="$dir" sh "$dir/scripts/install.sh" &&
/opt/etc/init.d/S99d2k status
```

Проверьте, что датапат и контроллер работают. Для проверки через ретранслятор временно отключите Peer-to-Peer в настройках звонков Telegram. Сделайте два звонка подряд, проверьте звук в обе стороны и верните прежнюю настройку. При проблемах с сетью остановите D2K командой `/opt/etc/init.d/S99d2k stop`. Автообновление из основного проекта может заменить локальную сборку.

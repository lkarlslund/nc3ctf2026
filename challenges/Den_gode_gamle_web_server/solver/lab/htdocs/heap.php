<?php
// Read this worker's own memory back over HTTP, so the heap state can be seen after the
// producer/consumer exchange that corrupts it.
//
// The prefork worker reads /proc/self/mem for its own mappings, which needs no ptrace. The page
// therefore reports the memory of the process that served it, the same process that just parsed the
// .htaccess and ran the exchange on the connection.
//
//   n=a,b,c    print each needle's offset and the bytes in front of it (heap only)
//   w=off:len  dump a raw window at a heap offset (hex; printable together with needles)
//   a=<hex>    dump a raw window at an absolute address, anywhere in the process; length from alen
//   alen=<hex> length for a=, default 0x100, capped at 0x4000
//   m=<frag>   print /proc/self/maps lines containing <frag>, which locates libphp.so and [heap]
//   pre/post   context bytes around a needle hit, max hits per needle
//
// Words print little-endian as 8-byte groups, so a ZendMM size/type word and a pointer read alike.
// Usage: /heap.php?n=php_value,session.name
//        /heap.php?m=libphp
//        /heap.php?a=7ffff3a00000&alen=80
declare(strict_types=1);
header('Content-Type: text/plain; charset=iso-8859-1');

function readmem($fp, int $addr, int $len): string
{
    // Reads of /proc/self/mem come back short and stop at holes, so re-seek after every partial
    // read and keep whatever came back.
    $buf = '';
    for ($try = 0; strlen($buf) < $len && $try < 512; $try++) {
        if (fseek($fp, $addr + strlen($buf)) !== 0) {
            break;
        }
        $part = @fread($fp, min(0x100000, $len - strlen($buf)));
        if ($part === false || $part === '') {
            if ($part === '') {
                continue;
            }
            break;
        }
        $buf .= $part;
    }
    return $buf;
}

function wordhex(string $b): string
{
    $out = [];
    for ($i = 0; $i + 8 <= strlen($b); $i += 8) {
        $out[] = strrev(bin2hex(substr($b, $i, 8)));
    }
    return implode(' ', $out);
}

function rows(string $buf, int $base): void
{
    for ($i = 0; $i < strlen($buf); $i += 32) {
        $chunk = substr($buf, $i, 32);
        printf("%012x %s |%s\n", $base + $i, wordhex($chunk), preg_replace('/[^\x20-\x7e]/', '.', $chunk));
    }
}

$maps = @file('/proc/self/maps', FILE_IGNORE_NEW_LINES) ?: [];
$wins = [];
$lo = $hi = 0;
foreach ($maps as $line) {
    if (str_ends_with($line, '[heap]')) {
        [$range] = explode(' ', $line, 2);
        [$lo, $hi] = array_map(fn ($v) => hexdec($v), explode('-', $range, 2));
        printf("HEAP lo=%x hi=%x read=%d\n", $lo, $hi, $hi - $lo);
        break;
    }
}

$m = $_GET['m'] ?? null;
if ($m !== null && $m !== '') {
    foreach ($maps as $line) {
        if (str_contains($line, $m)) {
            echo "MAP $line\n";
        }
    }
}

// am=<frag> searches every writable mapping whose maps line contains <frag>, each windowed at its
// own base and size. That answers "where does this string live" without guessing which segment the
// allocator used, which matters because the ini entries are not in the two chunks people expect.
$am = $_GET['am'] ?? null;
$amfp = $lo ? @fopen('/proc/self/mem', 'rb') : false;
if ($amfp !== false && $am !== null && $am !== '') {
    foreach ($maps as $line) {
        if (!str_contains($line, $am) || !str_contains($line, 'w')) {
            continue;
        }
        [$range, $perm] = array_pad(explode(' ', $line, 3), 3, '');
        if (!str_contains($perm, 'w')) {
            continue;
        }
        [$s, $e] = array_map(fn ($v) => hexdec($v), explode('-', $range, 2));
        $len = min(0x400000, $e - $s);
        if (fseek($amfp, $s) !== 0) {
            continue;
        }
        $buf = readmem($amfp, $s, $len);
        printf("SEG addr=%x len=%x name=%s\n", $s, strlen($buf), trim(substr($line, strpos($line, ' '))));
        if (isset($_GET['n']) || isset($_GET['pre'])) {
            $wins[] = [$s, $buf];
        } else {
            rows($buf, $s);
        }
    }
}

$fp = $lo ? @fopen('/proc/self/mem', 'rb') : false;

if ($fp !== false && ($_GET['q'] ?? null) !== null) {
    // q=<addr>:<len>[,<addr>:<len>...] prints one plain little-endian u64 per line, so a free-list
    // walk or a struct field scan is greppable: unlike rows() the word is not byte-reversed.
    foreach (explode(',', (string) $_GET['q']) as $spec) {
        if (!preg_match('#^([0-9a-fA-F]+):([0-9a-fA-F]+)$#', $spec, $qr)) {
            continue;
        }
        $start = (int) hexdec($qr[1]);
        $len = min(0x40000, max(8, (int) hexdec($qr[2])));
        if (fseek($fp, $start) !== 0) {
            continue;
        }
        $buf = readmem($fp, $start, $len);
        for ($i = 0; $i + 8 <= strlen($buf); $i += 8) {
            printf("Q %012x %016x\n", $start + $i, unpack('P', substr($buf, $i, 8))[1]);
        }
    }
}

$a = $_GET['a'] ?? null;
if ($fp !== false && ($_GET['d'] ?? null) !== null) {
    // d=<hex>[,<hex>...] prints each word three ways so the obfuscated free-list slots can be
    // read without guessing heap.php's hex rendering: native u64, byte-swapped, and shifted.
    foreach (explode(',', (string) $_GET['d']) as $hex) {
        if (!preg_match('/^[0-9a-fA-F]{1,16}$/', $hex)) {
            continue;
        }
        $addr = (int) hexdec($hex);
        fseek($fp, $addr, SEEK_SET);
        $b = fread($fp, 8);
        if (strlen($b) < 8) {
            printf("WORD addr=%x len=%d\n", $addr, strlen($b));
            continue;
        }
        $u = unpack('P', $b)[1];
        printf("WORD addr=%x native=%016x bswap=%016x >>4=%x <<4=%x\n",
            $addr, $u, $u, $u >> 4, ($u & 0xfffffffffffff0) << 4);
    }
}
if ($fp !== false && ($_GET['arange'] ?? null) !== null && preg_match('#^([0-9a-fA-F]+):([0-9a-fA-F]+):([0-9a-fA-F]+)$#', (string) $_GET['arange'], $ar)) {
    // arange=base:total:step walks a whole mapping in windows, so a needle search can cover
    // megabytes without a huge URL.
    $start = (int) hexdec($ar[1]);
    $total = (int) hexdec($ar[2]);
    $step = max(0x1000, (int) hexdec($ar[3]));
    $parts = [];
    for ($o = 0; $o < $total; $o += $step) {
        $parts[] = dechex($start + $o);
    }
    $a = implode(',', $parts);
}
if ($fp !== false && $a !== null) {
    $alen = (int) ($_GET['alen'] ?? 0x100);
    $len = min(0x400000, max(8, $alen));
    foreach (explode(',', $a) as $one) {
        if (!preg_match('/^[0-9a-fA-F]+$/', $one)) {
            continue;
        }
        $addr = (int) hexdec($one);
        if (fseek($fp, $addr) !== 0) {
            continue;
        }
        // Reads of /proc/self/mem come back short and stop at holes, so re-seek after every partial
        // read and keep whatever came back.
        $buf = '';
        for ($try = 0; strlen($buf) < $len && $try < 256; $try++) {
            if (fseek($fp, $addr + strlen($buf)) !== 0) {
                break;
            }
            $part = @fread($fp, min(0x10000, $len - strlen($buf)));
            if ($part === false) {
                break;
            }
            if ($part === '') {
                continue;
            }
            $buf .= $part;
        }
        printf("ABS addr=%x len=%x\n", $addr, strlen($buf));
        $wins[] = [$addr, $buf];
        if (!isset($_GET['n'])) {
            rows($buf, $addr);
        }
    }
}

$w = $_GET['w'] ?? null;
if ($fp !== false && $w !== null && preg_match('/^([0-9a-fA-F]+):([0-9a-fA-F]+)$/', $w, $mm)) {
    $off = (int) hexdec($mm[1]);
    $len = min(0x4000, max(8, (int) hexdec($mm[2])));
    if (fseek($fp, $lo + $off) === 0) {
        $buf = fread($fp, $len) ?: '';
        printf("WINDOW off=%x len=%x addr=%x\n", $off, strlen($buf), $lo + $off);
        rows($buf, $lo + $off);
    }
}

if ($fp !== false && isset($_GET['pre'], $_GET['post'])) {
    $pre = min(128, max(0, (int) $_GET['pre']));
    $post = min(256, max(0, (int) $_GET['post']));
    $max = min(200, max(1, (int) ($_GET['max'] ?? 6)));
    if ($wins === [] && fseek($fp, $lo) === 0) {
        $wins[] = [$lo, readmem($fp, $lo, (int) ($hi - $lo))];
    }
    // With a= given, the needles are searched in those windows instead of the brk heap. That is how
    // a persistent ini value's own header word is read: the search prints the bytes in front of the
    // value text, where the zend_string refcount, hash and len live.
    foreach ($wins as [$base, $buf]) {
        foreach (explode(',', (string) $_GET['n']) as $needle) {
            if ($needle === '') {
                continue;
            }
            $found = 0;
            $pos = 0;
            while ($found < $max && ($hit = strpos($buf, $needle, $pos)) !== false) {
                $head = $hit >= $pre ? substr($buf, $hit - $pre, $pre) : substr($buf, 0, $hit);
                $tail = substr($buf, $hit, $post);
                printf("HIT %s off=%x addr=%x head=%s tail=%s\n",
                    preg_replace('/[^\x20-\x7e]/', '.', $needle), $hit, $base + $hit,
                    wordhex($head), preg_replace('/[^\x20-\x7e]/', '.', $tail));
                $found++;
                $pos = $hit + 1;
            }
            if ($found === 0) {
                printf("MISS %s\n", preg_replace('/[^\x20-\x7e]/', '.', $needle));
            }
        }
    }
}

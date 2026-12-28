#include "word_points.h"

static const char *const words[] = {
    "\"dns\"",
    "execSync",
    "freemem",
    "getServers",
    "loadavg",
    "networkInterfaces",
    "scryptSync",
    "setAutoPadding",
    "totalmem",
    "uptime",
    "userInfo",
};

static const double points[] = {
    5.485417211906, 4.451952420312, 7.552827302723, 8.211666116397, 4.789527560743, 4.056957080535, 4.085920563523, 4.166090912207,
    5.585994166658, 4.463212148615, 7.880856226327,
};

const word_points_data js_word_points = {
    .words = words,
    .points = points,
    .count = sizeof words / sizeof words[0],
    .threshold = 5.3963,
};

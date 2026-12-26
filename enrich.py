from __future__ import annotations

import ipaddress
import re
from pathlib import Path

import settings

BASE = settings.BASE_DIR
OUI_PATH = settings.OUI_PATH

GAME_RULES: list[tuple[tuple[str, ...], str]] = [
    # 腾讯游戏 - 具体游戏
    (("pvp.qq.com", "wzry.qq.com", "hok.qq.com", "honorofkings.com"), "王者荣耀"),
    (("gp.qq.com", "gameforpeace.com"), "和平精英"),
    (("pubgmobile.com",), "PUBG Mobile"),
    (("pubg.com",), "PUBG"),
    (("wildrift.leagueoflegends.com", "lolm.qq.com"), "英雄联盟手游"),
    (("lol.qq.com", "leagueoflegends.com"), "英雄联盟"),
    (("val.qq.com", "valorant.com", "playvalorant.com"), "无畏契约"),
    (("cf.qq.com", "cfm.qq.com", "crossfire.qq.com", "crossfire.com"), "穿越火线"),
    (("dnf.qq.com", "dnfm.qq.com"), "地下城与勇士"),
    (("speed.qq.com",), "QQ飞车"),
    (("nz.qq.com",), "逆战"),
    (("wuxia.qq.com",), "天涯明月刀"),
    (("df.qq.com", "playdeltaforce.com"), "三角洲行动"),
    (("jcc.qq.com",), "金铲铲之战"),
    (("ymzx.qq.com",), "元梦之星"),
    (("aqtw.qq.com",), "暗区突围"),
    (("naruto.qq.com", "hyrz.qq.com"), "火影忍者"),
    (("codm.qq.com", "codm.com"), "使命召唤手游"),
    (("roco.qq.com", "17roco.com"), "洛克王国"),
    (("x5.qq.com",), "QQ炫舞"),
    (("roblox.qq.com", "roblox.cn", "roblox.com", "robloxdev.cn"), "Roblox"),
    (("wegame.com", "wegame.com.cn", "wegameplus.com"), "WeGame"),
    (("qqgame.qq.com",), "QQ游戏"),
    (("game.gtimg.cn", "game.gtimg.com", "gamecdns.gtimg.cn", "game.qq.com", "gcloudcs.com", "tencentstart.com"), "腾讯游戏"),
    (("anticheatexpert.com", "battlecare.net"), "腾讯游戏安全"),
    # 网易游戏 / 暴雪国服
    (("xyq.163.com", "my.163.com"), "梦幻西游"),
    (("dhxy.163.com", "xy2.163.com"), "大话西游"),
    (("yys.163.com",), "阴阳师"),
    (("id5.163.com",), "第五人格"),
    (("nsh.163.com",), "逆水寒"),
    (("party.163.com",), "蛋仔派对"),
    (("mrzh.163.com",), "明日之后"),
    (("stzb.163.com",), "率土之滨"),
    (("hy.163.com",), "荒野行动"),
    (("hs.163.com", "hearthstone.blizzard.com"), "炉石传说"),
    (("wow.163.com", "wow.blizzard.cn"), "魔兽世界"),
    (("battlenet.com.cn", "blizzard.cn", "blizzard.com", "battle.net"), "暴雪战网"),
    (("yjwujian.com", "yjwujian.cn"), "永劫无间"),
    (("yysls.cn",), "燕云十六声"),
    # 米哈游
    (("ys.mihoyo.com", "yuanshen.com", "genshinimpact.com"), "原神"),
    (("bhsr.com", "sr.mihoyo.com"), "崩坏：星穹铁道"),
    (("bh3.com", "bh3.mihoyo.com"), "崩坏3"),
    (("benghuai.com",), "崩坏学园2"),
    (("juequling.com", "zzz.mihoyo.com"), "绝区零"),
    (("themisweeps.com",), "未定事件簿"),
    (("mhystatic.com", "mhyurl.cn"), "米哈游"),
    # 库洛 / 鹰角 / 叠纸等
    (("aki-game.com", "aki-game2.com", "wutheringwaves.cn", "wutheringwaves.com"), "鸣潮"),
    (("kurogames.com", "kurogame.com", "kurobbs.com"), "库洛游戏"),
    (("arknights.com", "arknights.com.cn", "ak.hypergryph.com"), "明日方舟"),
    (("hypergryph.com", "hypergryph.net", "hypergryph.cn", "hycdn.cn", "hycdn.com"), "鹰角网络"),
    (("papegames.com", "papegames.cn", "nikkigames.com.cn", "nikkigames.cn"), "叠纸游戏"),
    (("dota2.com.cn", "dota2.com"), "Dota 2"),
    (("wanmei.com", "wmupd.com", "wmsj.cn", "laohu.com"), "完美世界"),
    (("sdo.com", "shengqugames.com"), "盛趣游戏"),
    (("ztgame.com", "zt-g.com"), "巨人网络"),
    (("37.com", "37games.com"), "37游戏"),
    (("4399.com", "4399.cn"), "4399游戏"),
    (("7k7k.com",), "7k7k游戏"),
    (("cbjq.com",), "尘白禁区"),
    (("xoyo.com", "xishanju.com", "seasungames.com", "seasungames.cn"), "西山居"),
    (("sanguosha.com", "sanguosha.cn"), "三国杀"),
    (("yokaverse.com", "yokagames.com"), "游卡"),
    (("lilithgames.com",), "莉莉丝游戏"),
    (("afkarena.com",), "剑与远征"),
    (("riseofkingdoms.com",), "万国觉醒"),
    (("9game.cn", "aligames.com", "lingxigames.com"), "灵犀互娱"),
    (("biligame.com", "biligame.net", "biligame.co", "bilibiligame.com", "bilibiligame.cn", "bilibiligame.net"), "哔哩哔哩游戏"),
    (("taptap.com", "taptap.cn", "taptap.io"), "TapTap"),
    # Supercell / 全球手游国服相关
    (("clashofclans.com",), "部落冲突"),
    (("clashroyale.com",), "皇室战争"),
    (("brawlstars.com", "brawlstars.cn"), "荒野乱斗"),
    (("hayday.com",), "卡通农场"),
    (("supercell.com",), "Supercell"),
]

SERVICE_RULES: list[tuple[tuple[str, ...], str]] = [
    (("workbuddy.ai",), "WorkBuddy"),
    (("codebuddy.ai",), "CodeBuddy"),
    (("ntp.org",), "NTP 对时"),
    (("tgalileo.com",), "腾讯"),
    (("weixin.qq.com", "wechat.com", "wx.qq.com", "weixin.com", "weixinbridge.com", "wxlivecdn.com"), "微信"),
    (("v.qq.com", "film.qq.com", "video.qq.com", "m.v.qq.com"), "腾讯视频"),
    (("y.qq.com", "music.qq.com", "qqmusic.qq.com"), "QQ音乐"),
    (("myqcloud.com", "tencent-cloud.net", "tencent-cloud.com", "tencentcos.cn", "qcloud.com"), "腾讯云"),
    (("qq.com", "qpic.cn", "gtimg.cn", "gtimg.com", "qlogo.cn"), "QQ"),
    (("tenpay.com",), "微信支付"),
    (("tencent.com", "tencent.cn"), "腾讯"),
    (("weibo.com", "weibo.cn", "weibocdn.com"), "微博"),
    (("sina.com.cn", "sina.cn", "sina.com", "sinaimg.cn", "sinaimg.com", "sinajs.cn", "sinaedge.com", "sinacdn.com", "sinastorage.com", "sina.com.hk"), "新浪"),
    (("feishu.cn", "larkoffice.com", "lark.com", "feishucdn.com", "larksuite.com"), "飞书"),
    (("doubao.com",), "豆包"),
    (("douyin.com", "douyinpic.com", "douyinvod.com", "douyincdn.com", "douyinstatic.com", "douyinliving.com", "amemv.com", "snssdk.com"), "抖音"),
    (("toutiao.com", "toutiaoimg.com"), "今日头条"),
    (("ixigua.com", "ixiguavideo.com"), "西瓜视频"),
    (("volces.com", "volcengine.com"), "火山引擎"),
    (("bytedance.com", "byteimg.com", "bytednsdoc.com", "pstatp.com", "byted.org", "bytegoofy.com"), "字节跳动"),
    (("pan.baidu.com",), "百度网盘"),
    (("tieba.baidu.com",), "百度贴吧"),
    (("baidu.com", "bdstatic.com", "bdimg.com", "bcebos.com", "baidustatic.com", "baiducontent.com"), "百度"),
    (("tmall.com", "tmall.hk"), "天猫"),
    (("taobao.com", "alicdn.com", "tb.cn", "taobaocdn.com", "alimama.com"), "淘宝"),
    (("alipay.com", "alipayobjects.com", "antgroup.com", "antfin.com", "alipaydns.com"), "支付宝"),
    (("aliyuncs.com", "aliyun.com", "alibabacloud.com", "alikunlun.com"), "阿里云"),
    (("amap.com", "autonavi.com", "amapapi.com"), "高德地图"),
    (("dingtalk.com",), "钉钉"),
    (("youku.com", "ykimg.com"), "优酷"),
    (("alibaba.com", "alibaba-inc.com", "1688.com"), "阿里巴巴"),
    (("jd.com", "360buyimg.com", "jdpay.com", "jdcloud.com"), "京东"),
    (("pinduoduo.com", "yangkeduo.com", "pddpic.com", "pddcdn.com"), "拼多多"),
    (("meituan.com", "meituan.net", "dianping.com", "sankuai.com"), "美团"),
    (("ele.me", "elemecdn.com"), "饿了么"),
    (("didi.com", "didi.cn", "didiglobal.com", "xiaojukeji.com"), "滴滴"),
    (("ctrip.com", "trip.com", "tripcdn.com"), "携程"),
    (("12306.cn",), "12306"),
    (("music.163.com",), "网易云音乐"),
    (("163.com", "126.com", "126.net", "netease.com", "163yun.com"), "网易"),
    (("kuaishou.com", "yximgs.com", "gifshow.com", "kwai.com"), "快手"),
    (("bilibili.com", "hdslb.com", "acgvideo.com", "bilivideo.com", "biliapi.net"), "哔哩哔哩"),
    (("iqiyi.com", "qiyipic.com", "iqiyipic.com"), "爱奇艺"),
    (("xiaohongshu.com", "xhscdn.com", "xhs.com"), "小红书"),
    (("zhihu.com", "zhimg.com"), "知乎"),
    (("douban.com", "doubanio.com"), "豆瓣"),
    (("sohu.com", "sohucs.com"), "搜狐"),
    (("ifeng.com",), "凤凰网"),
    (("thepaper.cn",), "澎湃新闻"),
    (("mi.com", "miui.com", "xiaomi.com", "xiaomi.net", "mi-img.com", "mifile.cn", "mijia.com", "miwifi.com", "xiaoaisound.com"), "小米"),
    (("huaweicloud.com",), "华为云"),
    (("hihonor.com", "honor.com"), "荣耀"),
    (("huawei.com", "hicloud.com", "dbankcloud.com", "dbankcloud.cn"), "华为"),
    (("apple.com", "icloud.com", "mzstatic.com", "aaplimg.com", "cdn-apple.com", "apple-cloudkit.com", "icloud-content.com", "apple-dns.net"), "苹果"),
    (("youtube.com", "ytimg.com", "googlevideo.com", "youtu.be"), "YouTube"),
    (("google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "ggpht.com", "gvt1.com", "gvt2.com", "google-analytics.com", "googlesyndication.com", "doubleclick.net", "googletagmanager.com", "android.com", "google.cn", "1e100.net"), "谷歌"),
    (("xboxlive.com", "xbox.com"), "Xbox"),
    (("microsoft.com", "microsoftonline.com", "microsoft", "hotmail.com", "msn.com", "live.com", "outlook.com", "office.com", "office365.com", "windowsupdate.com", "msftconnecttest.com", "bing.com", "azure.com", "azureedge.net", "msedge.net", "aka.ms", "sharepoint.com", "onedrive.com"), "微软"),
    (("amazon.com", "amazonaws.com", "cloudfront.net", "amazon-adsystem.com"), "亚马逊 AWS"),
    (("cloudflare.com", "cloudflare-dns.com", "cloudflareinsights.com", "cloudflare.net", "workers.dev"), "Cloudflare"),
    (("akamai.net", "akamaihd.net", "akamaized.net", "edgesuite.net", "edgekey.net"), "Akamai"),
    (("fastly.net", "fastlylb.net"), "Fastly"),
    (("github.com", "githubusercontent.com", "githubassets.com", "github.io", "ghcr.io"), "GitHub"),
    (("deepseek.com",), "DeepSeek"),
    (("openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"), "OpenAI"),
    (("facebook.com", "fbcdn.net", "instagram.com", "whatsapp.net", "whatsapp.com", "meta.com"), "Meta"),
    (("twitter.com", "x.com", "twimg.com"), "X"),
    (("tiktok.com", "tiktokv.com", "musical.ly"), "TikTok"),
    (("netflix.com", "nflxvideo.net"), "Netflix"),
    (("spotify.com", "scdn.co"), "Spotify"),
    (("telegram.org", "t.me", "telegram.me"), "Telegram"),
    (("discord.com", "discordapp.com", "discord.gg", "discordcdn.com"), "Discord"),
    (("slack.com", "slack-edge.com"), "Slack"),
    (("zoom.us", "zoom.com"), "Zoom"),
    (("dropbox.com",), "Dropbox"),
    (("notion.so", "notion.com"), "Notion"),
    (("figma.com",), "Figma"),
    (("vercel.com",), "Vercel"),
    (("npmjs.org", "npmjs.com"), "npm"),
    (("pypi.org", "pythonhosted.org"), "PyPI"),
    (("docker.com", "docker.io"), "Docker"),
    (("stackoverflow.com", "stackexchange.com"), "Stack Overflow"),
    (("wikipedia.org", "wikimedia.org"), "维基百科"),
    (("linkedin.com", "licdn.com"), "LinkedIn"),
    (("wo.cn", "10010.com", "unicom.com"), "中国联通"),
    (("10086.cn", "chinamobile.com"), "中国移动"),
    (("189.cn", "chinatelecom.com.cn"), "中国电信"),
    (("moji.com",), "墨迹天气"),
    (("midea.com", "midea.cn"), "美的"),
    (("haier.com",), "海尔"),
    (("gree.com",), "格力"),
    (("hisense.com",), "海信"),
    (("tcl.com",), "TCL"),
    (("sony.com", "sony.net"), "索尼"),
    (("samsung.com", "samsungapps.com"), "三星"),
    (("tuya.com", "tuyacn.com", "tuya-inc.com"), "涂鸦智能"),
    (("ezviz.com", "ezvizlife.com"), "萤石"),
    (("hikvision.com", "hikvision.com.cn"), "海康威视"),

    (("b23.tv", "biliapi.com", "bilivideo.cn", "biliimg.com"), "哔哩哔哩"),
    (("71.am", "iqiyi.cn"), "爱奇艺"),
    (("tudou.com",), "优酷"),
    (("xhslink.com", "xhscdn.net"), "小红书"),
    (("ksapisrv.com", "kuaishouzt.com", "kwimgs.com"), "快手"),
    (("douyu.com", "douyucdn.cn", "douyucdn2.cn"), "斗鱼"),
    (("huya.com", "msstatic.com", "huyaimg.com"), "虎牙"),
    (("kugou.com", "kugou.net"), "酷狗音乐"),
    (("kuwo.cn", "kuwo.com"), "酷我音乐"),
    (("tencentmusic.com",), "腾讯音乐"),
    (("url.cn", "weiyun.com", "idqqimg.com", "docs.qq.com"), "腾讯"),
    (("bytecdn.cn", "bytedns.net", "bytedns1.com", "zijieapi.com", "sbyteimg.com"), "字节跳动"),
    (("iesdouyin.com",), "抖音"),
    (("bdycdn.cn", "bdurl.cn", "bdurl.net", "bcevod.com", "baidupan.com", "yunjiasu-cdn.net"), "百度"),
    (("tbcdn.cn", "alicdn.net", "mmstat.com", "tanx.com", "kunlunslb.com"), "淘宝"),
    (("mtyun.com",), "美团"),
    (("ksyun.com",), "金山云"),
    (("myhuaweicloud.com", "huaweicloud.cn"), "华为云"),
    (("windows.com", "windows.net", "skype.com", "msftncsi.com"), "微软"),
    (("me.com", "mac.com", "appstore.com", "itunes.com", "icloud.com.cn", "apple.com.cn"), "苹果"),
    (("netease.im",), "网易"),
    (("focus.cn",), "搜狐"),
    (("jd.hk", "jd.id"), "京东"),
    (("pinduoduo.net",), "拼多多"),
    (("playstation.com", "playstation.net"), "PlayStation"),
    (("nintendo.com", "nintendo.net"), "Nintendo"),
    (("steampowered.com", "steamcommunity.com", "steamstatic.com", "steamserver.net"), "Steam"),
    (("epicgames.com", "unrealengine.com"), "Epic Games"),
    (("mihoyo.com", "miyoushe.com", "hoyoverse.com"), "米哈游"),
    (("dahuasecurity.com", "dahua.com"), "大华"),
    (("qhimg.com", "qhmsg.com", "qhres.com", "360.cn", "360.com"), "360"),
    (("so.com",), "360搜索"),
    (("sogou.com", "sogoucdn.com"), "搜狗"),
    (("wps.cn", "wps.com", "kdocs.cn", "wpscdn.cn"), "WPS"),
]

SERVICE_RULES = GAME_RULES + SERVICE_RULES

MULTI_PART_SUFFIXES = {
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "com.hk", "com.tw",
    "com.au", "co.uk", "co.jp", "com.sg", "com.my", "com.vn", "co.kr",
    "com.br", "com.mx", "com.tr", "com.ru", "co.in", "com.ph", "com.id",
    "com.th", "co.nz", "com.ar", "com.co", "com.pe", "com.ua", "com.pl",
    "com.es", "com.fr", "com.de", "com.it",
}

VENDOR_RULES: list[tuple[str, str]] = [
    ("xiaomi", "Xiaomi"),
    ("apple", "Apple"),
    ("huawei", "Huawei"),
    ("honor", "Honor"),
    ("samsung", "Samsung"),
    ("oppo", "OPPO"),
    ("vivo", "vivo"),
    ("oneplus", "OnePlus"),
    ("realme", "realme"),
    ("meizu", "Meizu"),
    ("lenovo", "Lenovo"),
    ("motorola", "Motorola"),
    ("intel", "Intel"),
    ("asustek", "ASUS"),
    ("asus", "ASUS"),
    ("dell", "Dell"),
    ("hewlett", "HP"),
    ("hp inc", "HP"),
    ("acer", "Acer"),
    ("micro-star", "MSI"),
    ("msi", "MSI"),
    ("gigabyte", "Gigabyte"),
    ("raspberry", "Raspberry Pi"),
    ("espressif", "Espressif"),
    ("tuya", "Tuya"),
    ("sonos", "Sonos"),
    ("bose", "Bose"),
    ("nintendo", "Nintendo"),
    ("sony", "Sony"),
    ("panasonic", "Panasonic"),
    ("midea", "Midea"),
    ("haier", "Haier"),
    ("gree", "Gree"),
    ("hisense", "Hisense"),
    ("tcl", "TCL"),
    ("tp-link", "TP-Link"),
    ("tplink", "TP-Link"),
    ("netgear", "NETGEAR"),
    ("ubiquiti", "Ubiquiti"),
    ("mikrotik", "MikroTik"),
    ("cisco", "Cisco"),
    ("hikvision", "Hikvision"),
    ("dahua", "Dahua"),
    ("ezviz", "EZVIZ"),
    ("google", "Google"),
    ("amazon", "Amazon"),
    ("microsoft", "Microsoft"),
    ("garmin", "Garmin"),
    ("withings", "Withings"),
    ("netatmo", "Netatmo"),
    ("lumi", "Xiaomi"),
    ("qualcomm", "Qualcomm"),
    ("broadcom", "Broadcom"),
    ("mediatek", "MediaTek"),
    ("zhejiang dahua", "Dahua"),
    ("hangzhou hikvision", "Hikvision"),
    ("beijing xiaomi", "Xiaomi"),
]

TYPE_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("tablet", re.compile(r"ipad|matepad|tablet|\bpad\b|\btab\b|平板|talih")),
    ("phone", re.compile(r"iphone|android|phone|redmi|huawei|honor|oppo|vivo|oneplus|realme|meizu|pixel|galaxy|samsung|moto|nova|mate|pla-al|手机")),
    ("laptop", re.compile(r"macbook|laptop|thinkpad|notebook|笔记本|\bmac\b")),
    ("desktop", re.compile(r"desktop|windows|win-|pc-|工作站")),
    ("tv", re.compile(r"apple-?tv|chromecast|mibox|mi-?box|tvbox|smarttv|\btv\b|television|投影|电视")),
    ("speaker", re.compile(r"homepod|sonos|speaker|audio|\becho\b|soundbar|音箱")),
    ("watch", re.compile(r"apple-?watch|\bwatch\b|\bband\b|手表|手环")),
    ("camera", re.compile(r"camera|\bipc\b|\bcam\b|doorbell|摄像头|监控|ezviz|tapo|hikvision")),
    ("game", re.compile(r"playstation|\bps[345]\b|xbox|nintendo|switch|游戏机")),
    ("printer", re.compile(r"printer|打印|epson|canon")),
    ("router", re.compile(r"router|openwrt|mesh|\bap\b|tplink|tp-link")),
    ("iot", re.compile(r"midea|haier|gree|hisense|air ?condition|washer|fridge|socket|plug|bulb|lamp|light|smart|miot|tuya|sensor|thermostat|vacuum|扫地|空调|冰箱|洗衣机|插座")),
]

VENDOR_TYPE: list[tuple[str, str]] = [
    ("espressif", "iot"),
    ("tuya", "iot"),
    ("itead", "iot"),
    ("shelly", "iot"),
    ("sonoff", "iot"),
    ("beken", "iot"),
    ("midea", "iot"),
    ("haier", "iot"),
    ("gree", "iot"),
    ("lumi", "iot"),
    ("hikvision", "camera"),
    ("dahua", "camera"),
    ("ezviz", "camera"),
    ("reolink", "camera"),
    ("sonos", "speaker"),
    ("bose", "speaker"),
    ("harman", "speaker"),
    ("jbl", "speaker"),
    ("nintendo", "game"),
    ("valve", "game"),
    ("sony", "tv"),
    ("panasonic", "tv"),
    ("sharp", "tv"),
    ("tcl", "tv"),
    ("hisense", "tv"),
    ("skyworth", "tv"),
    ("garmin", "watch"),
    ("withings", "watch"),
    ("huami", "watch"),
    ("amazfit", "watch"),
    ("tp-link", "router"),
    ("netgear", "router"),
    ("ubiquiti", "router"),
    ("mikrotik", "router"),
    ("cisco", "router"),
    ("tenda", "router"),
    ("totolink", "router"),
    ("ruijie", "router"),
    ("canon", "printer"),
    ("epson", "printer"),
    ("brother", "printer"),
    ("xerox", "printer"),
    ("apple", "laptop"),
    ("intel", "laptop"),
    ("asustek", "laptop"),
    ("lenovo", "laptop"),
    ("dell", "laptop"),
    ("hp inc", "laptop"),
    ("hewlett", "laptop"),
    ("hp", "laptop"),
    ("acer", "laptop"),
    ("micro-star", "laptop"),
    ("gigabyte", "laptop"),
    ("raspberry", "desktop"),
    ("huawei", "phone"),
    ("honor", "phone"),
    ("xiaomi", "phone"),
    ("samsung", "phone"),
    ("oppo", "phone"),
    ("vivo", "phone"),
    ("oneplus", "phone"),
    ("realme", "phone"),
    ("meizu", "phone"),
    ("motorola", "phone"),
    ("google", "phone"),
]

_OUI: dict[str, str] | None = None


def load_oui() -> dict[str, str]:
    global _OUI
    if _OUI is not None:
        return _OUI
    table: dict[str, str] = {}
    try:
        with OUI_PATH.open("r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if not line or line.startswith("#"):
                    continue
                parts = line.strip().split(None, 1)
                if len(parts) < 2:
                    continue
                prefix = parts[0].upper()
                if not re.fullmatch(r"[0-9A-F]{6,9}", prefix):
                    continue
                vendor = parts[1].strip()
                if vendor:
                    table[prefix] = vendor
    except FileNotFoundError:
        pass
    _OUI = table
    return table


def is_random_mac(mac: str | None) -> bool:
    if not mac:
        return False
    cleaned = mac.replace(":", "").replace("-", "")
    if len(cleaned) < 2:
        return False
    try:
        return bool(int(cleaned[:2], 16) & 2)
    except ValueError:
        return False


def short_vendor(raw: str | None) -> str | None:
    if not raw:
        return None
    low = raw.lower()
    for token, name in VENDOR_RULES:
        if token in low:
            return name
    cleaned = re.sub(
        r"\b(co\.?,?\s*ltd\.?|company|corporation|corp\.?|inc\.?|ltd\.?|limited|llc|gmbh|s\.a\.|sas|plc|llp)\b\.?",
        "", raw, flags=re.I)
    cleaned = re.sub(r"[,\s]+", " ", cleaned).strip(" ,.-")
    if len(cleaned) > 24:
        cleaned = cleaned[:24].rstrip(" ,.-")
    return cleaned or raw[:24]


def vendor_for_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
    if len(cleaned) < 6:
        return None
    if int(cleaned[:2], 16) & 2:
        return None
    table = load_oui()
    return table.get(cleaned[:9]) or table.get(cleaned[:6])


def infer_device_type(vendor: str | None, hostname: str | None, alias: str | None) -> str:
    text = " ".join(x for x in (hostname, alias) if x).lower()
    if text:
        for kind, pattern in TYPE_RULES:
            if pattern.search(text):
                return kind
    vendor_l = (vendor or "").lower()
    if vendor_l:
        for token, kind in VENDOR_TYPE:
            if token in vendor_l:
                return kind
    return "unknown"


def enrich_device(mac: str | None, hostname: str | None, alias: str | None) -> dict[str, str | None]:
    random_mac = is_random_mac(mac)
    raw_vendor = None if random_mac else vendor_for_mac(mac)
    vendor = short_vendor(raw_vendor) if raw_vendor else ("随机 MAC" if random_mac else None)
    dtype = infer_device_type(vendor if vendor != "随机 MAC" else raw_vendor, hostname, alias)
    return {"vendor": vendor, "device_type": dtype}


def base_domain(domain: str) -> str:
    d = domain.lower().strip(".")
    parts = d.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return d


KEYWORD_RULES: list[tuple[tuple[str, ...], str]] = [
    (("doubao",), "豆包"),
    (("douyin", "amemv", "snssdk"), "抖音"),
    (("toutiao",), "今日头条"),
    (("ixigua",), "西瓜视频"),
    (("feishu", "lark", "larksuite"), "飞书"),
    (("volces", "volcengine"), "火山引擎"),
    (("bytedance", "byteimg", "bytecdn", "bytedns", "pstatp", "bytegoofy", "zijieapi"), "字节跳动"),
    (("bilibili", "hdslb", "acgvideo", "bilivideo", "biliapi", "biliimg"), "哔哩哔哩"),
    (("iqiyi", "qiyipic"), "爱奇艺"),
    (("xiaohongshu", "xhscdn", "xhslink"), "小红书"),
    (("kuaishou", "kwai", "yximgs", "gifshow"), "快手"),
    (("kugou",), "酷狗音乐"),
    (("kuwo",), "酷我音乐"),
    (("huya",), "虎牙"),
    (("douyu",), "斗鱼"),
    (("meituan", "sankuai", "dianping"), "美团"),
    (("pinduoduo", "yangkeduo", "pddpic"), "拼多多"),
    (("360buyimg", "jdcloud"), "京东"),
    (("alicdn", "taobao", "tmall", "alimama", "mmstat", "tanx"), "淘宝"),
    (("alipay", "antgroup", "antfin"), "支付宝"),
    (("aliyuncs", "aliyun", "alibabacloud", "alikunlun"), "阿里云"),
    (("alibaba",), "阿里巴巴"),
    (("amap", "autonavi"), "高德地图"),
    (("dingtalk",), "钉钉"),
    (("youku", "ykimg"), "优酷"),
    (("netease",), "网易"),
    (("zhihu", "zhimg"), "知乎"),
    (("douban", "doubanio"), "豆瓣"),
    (("xiaomi", "miui", "miwifi", "mijia", "mi-img", "mifile", "xiaoaisound"), "小米"),
    (("huawei", "hicloud", "dbankcloud", "huaweicloud"), "华为"),
    (("apple", "icloud", "mzstatic", "aaplimg", "apple-cloudkit"), "苹果"),
    (("youtube", "ytimg", "googlevideo"), "YouTube"),
    (("google", "gstatic", "googleapis", "ggpht", "gvt1", "gvt2", "googleusercontent", "1e100"), "谷歌"),
    (("microsoft", "msn", "hotmail", "outlook", "office", "windowsupdate", "bing", "azure", "msedge", "xbox", "msft"), "微软"),
    (("cloudflare",), "Cloudflare"),
    (("akamai",), "Akamai"),
    (("fastly",), "Fastly"),
    (("amazonaws", "cloudfront", "amazon"), "亚马逊 AWS"),
    (("github",), "GitHub"),
    (("deepseek",), "DeepSeek"),
    (("openai", "chatgpt", "oaistatic", "oaiusercontent"), "OpenAI"),
    (("facebook", "fbcdn", "instagram", "whatsapp", "meta"), "Meta"),
    (("twitter", "twimg"), "X"),
    (("tiktok",), "TikTok"),
    (("netflix", "nflxvideo"), "Netflix"),
    (("spotify",), "Spotify"),
    (("telegram",), "Telegram"),
    (("discord",), "Discord"),
    (("slack",), "Slack"),
    (("zoom",), "Zoom"),
    (("dropbox",), "Dropbox"),
    (("notion",), "Notion"),
    (("figma",), "Figma"),
    (("vercel",), "Vercel"),
    (("npmjs",), "npm"),
    (("pypi", "pythonhosted"), "PyPI"),
    (("docker",), "Docker"),
    (("stackoverflow", "stackexchange"), "Stack Overflow"),
    (("wikipedia", "wikimedia"), "维基百科"),
    (("linkedin", "licdn"), "LinkedIn"),
    (("midea",), "美的"),
    (("haier",), "海尔"),
    (("gree",), "格力"),
    (("hisense",), "海信"),
    (("tcl",), "TCL"),
    (("hikvision",), "海康威视"),
    (("dahuasecurity",), "大华"),
    (("ezviz",), "萤石"),
    (("tuya",), "涂鸦智能"),
    (("samsung",), "三星"),
    (("sony",), "索尼"),
    (("sina",), "新浪"),
    (("weibo",), "微博"),
    (("sohu",), "搜狐"),
    (("ifeng",), "凤凰网"),
    (("gtimg", "qpic", "qlogo", "idqqimg", "qq"), "QQ"),
    (("tencent", "myqcloud", "qcloud"), "腾讯"),
    (("baidu", "bdstatic", "bcebos", "bdimg"), "百度"),
    (("bdycdn", "bdurl", "bcevod"), "百度"),
    (("qhimgs", "qhimg", "qhmsg", "qhres", "360"), "360"),
    (("sogou",), "搜狗"),
]

GAME_KEYWORD_RULES: list[tuple[tuple[str, ...], str]] = [
    (("honorofkings",), "王者荣耀"),
    (("gameforpeace",), "和平精英"),
    (("pubgmobile",), "PUBG Mobile"),
    (("wildrift",), "英雄联盟手游"),
    (("valorant",), "无畏契约"),
    (("wutheringwaves",), "鸣潮"),
    (("arknights",), "明日方舟"),
    (("genshin",), "原神"),
    (("hkrpg", "starrail"), "崩坏：星穹铁道"),
    (("zenless",), "绝区零"),
    (("yjwujian",), "永劫无间"),
    (("yysls",), "燕云十六声"),
    (("sanguosha",), "三国杀"),
    (("clashofclans",), "部落冲突"),
    (("clashroyale",), "皇室战争"),
    (("brawlstars",), "荒野乱斗"),
    (("supercell",), "Supercell"),
]

KEYWORD_RULES = GAME_KEYWORD_RULES + KEYWORD_RULES

SERVICE_CATEGORY: dict[str, str] = {
    "微信": "社交", "QQ": "社交", "微博": "社交", "小红书": "社交", "知乎": "社区", "豆瓣": "社区", "百度贴吧": "社区",
    "Telegram": "社交", "Discord": "社交", "Meta": "社交", "X": "社交", "LinkedIn": "社交", "Slack": "办公协作",
    "新浪": "新闻资讯", "今日头条": "新闻资讯", "网易": "新闻资讯", "搜狐": "新闻资讯", "凤凰网": "新闻资讯",
    "澎湃新闻": "新闻资讯", "维基百科": "工具",
    "抖音": "视频", "快手": "视频", "哔哩哔哩": "视频", "腾讯视频": "视频", "优酷": "视频", "爱奇艺": "视频",
    "YouTube": "视频", "Netflix": "视频", "TikTok": "视频", "斗鱼": "视频", "虎牙": "视频", "西瓜视频": "视频",
    "QQ音乐": "音乐", "网易云音乐": "音乐", "酷狗音乐": "音乐", "酷我音乐": "音乐", "腾讯音乐": "音乐", "Spotify": "音乐",
    "Xbox": "游戏", "PlayStation": "游戏", "Nintendo": "游戏", "Steam": "游戏", "Epic Games": "游戏", "米哈游": "游戏",
    "淘宝": "电商", "天猫": "电商", "京东": "电商", "拼多多": "电商", "阿里巴巴": "电商",
    "支付宝": "支付金融", "微信支付": "支付金融",
    "阿里云": "云服务", "腾讯云": "云服务", "华为云": "云服务", "亚马逊 AWS": "云服务", "Cloudflare": "云服务",
    "Akamai": "云服务", "Fastly": "云服务", "金山云": "云服务", "火山引擎": "云服务",
    "豆包": "AI", "DeepSeek": "AI", "OpenAI": "AI",
    "飞书": "办公协作", "钉钉": "办公协作", "Zoom": "办公协作", "Notion": "办公协作", "Figma": "办公协作",
    "WorkBuddy": "办公协作",
    "GitHub": "开发", "CodeBuddy": "开发", "npm": "开发", "PyPI": "开发", "Docker": "开发", "Vercel": "开发",
    "Stack Overflow": "开发",
    "百度": "搜索",
    "高德地图": "出行", "滴滴": "出行", "携程": "出行", "12306": "出行",
    "美团": "本地生活", "饿了么": "本地生活",
    "中国联通": "运营商", "中国移动": "运营商", "中国电信": "运营商",
    "小米": "科技数码", "华为": "科技数码", "荣耀": "科技数码", "苹果": "科技数码", "三星": "科技数码",
    "索尼": "科技数码", "腾讯": "科技数码", "字节跳动": "科技数码", "微软": "科技数码", "谷歌": "科技数码",
    "OPPO": "科技数码", "vivo": "科技数码",
    "美的": "智能家居", "海尔": "智能家居", "格力": "智能家居", "海信": "智能家居", "TCL": "智能家居",
    "涂鸦智能": "智能家居", "萤石": "智能家居", "海康威视": "智能家居", "大华": "智能家居",
    "百度网盘": "工具", "Dropbox": "工具", "墨迹天气": "工具", "NTP 对时": "系统服务",
    "360": "科技数码", "360搜索": "搜索", "搜狗": "搜索", "WPS": "办公协作",
}


for _game_suffixes, _game_label in GAME_RULES:
    SERVICE_CATEGORY.setdefault(_game_label, "游戏")

CATEGORY_KEYWORDS: list[tuple[tuple[str, ...], str]] = [
    (("news", "daily", "times", "post", "press", "media"), "新闻资讯"),
    (("game", "games", "play", "esport"), "游戏"),
    (("video", "vod", "tv", "live", "movie", "film"), "视频"),
    (("music", "audio", "radio"), "音乐"),
    (("shop", "mall", "store", "buy", "market"), "电商"),
    (("pay", "bank", "finance", "wallet"), "支付金融"),
    (("edu", "school", "learn", "study", "course"), "教育"),
    (("mail",), "邮箱"),
    (("cloud", "cdn", "oss", "aws", "hosting"), "云服务"),
    (("tech", "soft", "digital", "lab"), "科技数码"),
    (("ai",), "AI"),
    (("dev", "git", "code"), "开发"),
    (("map", "travel", "trip", "taxi", "train", "flight"), "出行"),
    (("food", "eat", "restaurant"), "本地生活"),
]


def infer_category_from_tokens(labels: list[str]) -> str:
    for label in labels:
        for tokens, cat in CATEGORY_KEYWORDS:
            for tok in tokens:
                if len(tok) <= 3:
                    if label == tok or label.startswith(tok + "-") or label.endswith("-" + tok):
                        return cat
                elif tok in label:
                    return cat
    return "其他"


def category_for_service(service: str | None) -> str:
    if not service:
        return "其他"
    if service in SERVICE_CATEGORY:
        return SERVICE_CATEGORY[service]
    low = service.lower()
    if low in ("", "未知目标"):
        return "其他"
    return infer_category_from_tokens(low.split("."))


def classify_full(domain: str | None) -> tuple[str, str]:
    if not domain:
        return ("未知目标", "其他")
    d = str(domain).strip().lower().rstrip(".")
    if not d:
        return ("未知目标", "其他")
    try:
        ipaddress.ip_address(d)
        return (d, "其他")
    except ValueError:
        pass
    for suffixes, label in SERVICE_RULES:
        for suffix in suffixes:
            if d == suffix or d.endswith("." + suffix):
                return (label, category_for_service(label))
    labels = d.split(".")
    for tokens, label in KEYWORD_RULES:
        for label_part in labels:
            if any(tok in label_part for tok in tokens):
                return (label, category_for_service(label))
    base = base_domain(d)
    return (base, infer_category_from_tokens(base.split(".")))


def classify_domain(domain: str | None) -> str:
    return classify_full(domain)[0]

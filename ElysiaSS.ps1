# Elysia SS - controle anti-triche Minecraft, en LECTURE SEULE. Meme moteur et meme interface que ElysiaSS.exe.
#
#   irm https://raw.githubusercontent.com/HeatzyV2/ElysiaSS/main/ElysiaSS.ps1 | iex
#   ou, avec le fichier : powershell -ExecutionPolicy Bypass -File ElysiaSS.ps1
#
# Fichier genere par ps1/build.ps1 a partir de src/ : ne pas le modifier a la main.
# Contenu : 1. les donnees (signatures, empreintes de cheats)  2. la fenetre (XAML)  3. le moteur (C#)  4. le lancement, tout en bas.
# Le code C# est compile sur place par Windows PowerShell (Add-Type) : rien n'est telecharge ni installe.
param([switch]$Eleve)
$ErrorActionPreference = 'Stop'

$signatures = @'
{
  "version": 1,
  "_note": "Starter list, to be maintained by staff. fileNames = weak evidence (name only, severity lowered by one). packages = class paths inside the jar (strong). sha256 = exact file match (strongest). Obfuscated clients (Vape, Doomsday...) need hashes or process/memory signatures: do not rely on names alone.",
  "entries": [
    { "name": "Doomsday", "category": "Cheat client", "severity": "High", "fileNames": ["doomsdayclient", "doomsday client"], "packages": ["doomsday/client"] },
    { "name": "Argon", "category": "Cheat client", "severity": "High", "fileNames": ["argonclient", "argon client"], "packages": ["dev/lvstrng/argon"] },
    { "name": "Prestige", "category": "Cheat client", "severity": "High", "fileNames": ["prestigeclient", "prestige client", "prestige injector"], "packages": ["dev/zprestige/", "prestige/client/"] },
    { "name": "Boze", "category": "Cheat client", "severity": "High", "fileNames": ["bozeclient"], "packages": ["dev/boze/"] },
    { "name": "Lambda", "category": "Cheat client", "severity": "High", "fileNames": ["lambda-client", "lambdaclient"], "packages": ["com/lambda/client/"] },
    { "name": "Kami", "category": "Cheat client", "severity": "High", "fileNames": ["kamiblue", "kami-blue"], "packages": ["me/zeroeightsix/kami/"] },
    { "name": "Earthhack", "category": "Cheat client", "severity": "High", "fileNames": ["earthhack", "3arthh4ck"], "packages": ["me/earth/earthhack/"] },
    { "name": "OyVey", "category": "Cheat client", "severity": "High", "fileNames": ["oyvey"], "packages": ["me/alpha432/oyvey/"] },
    { "name": "Anubis", "category": "Cheat client", "severity": "High", "fileNames": ["anubisclient", "anubis client"], "packages": ["net/anubis/client"] },
    { "name": "Aurora", "category": "Cheat client", "severity": "High", "fileNames": ["auroraclient"], "packages": ["dev/quelchi/aurora"] },
    { "name": "Novoline", "category": "Cheat client", "severity": "High", "fileNames": ["novoline"], "packages": ["cc/novoline/"] },
    { "name": "Krypton / Dqrkis / Gypsyy (ghost client)", "category": "Cheat client", "severity": "High", "fileNames": ["dqrkis", "gypsyy", "sakurwa", "kryptonclient"], "packages": [] },
    { "name": "Cheat Engine", "category": "Memory editor", "severity": "High", "fileNames": ["cheatengine", "cheat engine", "cheatengine-x"], "packages": [] },
    { "name": "Injector", "category": "Injection tool", "severity": "Medium", "fileNames": ["injector", "extreme injector", "xenos", "dllinjector"], "packages": [] },
    { "name": "AUTISM Client", "category": "Cheat client (packet / macro / dupe toolkit)", "severity": "High", "fileNames": ["autism client", "autismclient"], "packages": ["autismclient/"] },
    { "name": "Meteor Client", "category": "Cheat client", "severity": "High", "fileNames": ["meteor-client", "meteor client"], "packages": ["meteordevelopment/meteorclient"] },
    { "name": "Wurst", "category": "Cheat client", "severity": "High", "fileNames": ["wurst"], "packages": ["net/wurstclient"] },
    { "name": "LiquidBounce", "category": "Cheat client", "severity": "High", "fileNames": ["liquidbounce"], "packages": ["net/ccbluex/liquidbounce"] },
    { "name": "Aristois", "category": "Cheat client", "severity": "High", "fileNames": ["aristois"], "packages": ["us/aristois", "net/aristois/"] },
    { "name": "Impact", "category": "Cheat client", "severity": "High", "fileNames": ["impactclient", "impact client"], "packages": ["clientapi/impact", "net/futureclient/impact"] },
    { "name": "Future", "category": "Cheat client", "severity": "High", "fileNames": ["futureclient", "future client"], "packages": ["net/futureclient"] },
    { "name": "RusherHack", "category": "Cheat client", "severity": "High", "fileNames": ["rusherhack"], "packages": ["org/rusherhack"] },
    { "name": "BleachHack", "category": "Cheat client", "severity": "High", "fileNames": ["bleachhack"], "packages": ["org/bleachhack"] },
    { "name": "ThunderHack", "category": "Cheat client", "severity": "High", "fileNames": ["thunderhack"], "packages": ["thunder/hack"] },
    { "name": "Salhack", "category": "Cheat client", "severity": "High", "fileNames": ["salhack"], "packages": ["me/ionar/salhack"] },
    { "name": "Konas", "category": "Cheat client", "severity": "High", "fileNames": ["konas"], "packages": ["com/konasclient"] },
    { "name": "Phobos", "category": "Cheat client", "severity": "High", "fileNames": ["phobos"], "packages": ["me/earth/phobos"] },
    { "name": "Sigma", "category": "Cheat client", "severity": "High", "fileNames": ["sigmaclient", "sigma client"], "packages": [] },
    { "name": "Rise", "category": "Cheat client", "severity": "High", "fileNames": ["riseclient", "rise client"], "packages": [] },
    { "name": "Vape", "category": "Cheat client", "severity": "High", "fileNames": ["vape", "vapev4", "vapelite"], "packages": ["vape/gui/"] },
    { "name": "Raven", "category": "Cheat client", "severity": "High", "fileNames": ["ravenb", "raven b+", "ravenbplus"], "packages": ["keystrokesmod/raven"] },
    { "name": "Freecam", "category": "Mod to review (server rules)", "severity": "Medium", "fileNames": ["freecam"], "packages": ["net/xolt/freecam"] },
    { "name": "Baritone", "category": "Mod to review (server rules)", "severity": "Medium", "fileNames": ["baritone"], "packages": ["baritone/api"] },
    { "name": "X-Ray", "category": "Mod to review (server rules)", "severity": "Medium", "fileNames": ["xray", "x-ray", "advancedxray"], "packages": ["pro/mikey/xray", "com/xray"] },
    { "name": "Auto clicker", "category": "Auto clicker", "severity": "Medium", "fileNames": ["autoclicker", "auto clicker", "opautoclicker", "gsautoclicker", "speedautoclicker", "murgee", "fastclicker", "autoclick"], "packages": [] },
    { "name": "Macro software", "category": "Macro", "severity": "Medium", "fileNames": ["autohotkey", "tinytask", "pulover", "jitbit", "macrorecorder", "xmousebutton"], "packages": [] }
  ]
}
'@

$empreintes = @'
002b97c403fead3d;selene;C
00feea7a2fd39fbb;north;C
01d80ac084dea5d1;sakurwa;C
026aaa200d02eccf;gypsyy;S
032a0f4478f7b817;europe;C
037e3ec22fd02d5b;panter;C
0399e7d51301fddb;evaware;C
03ae78ff6f432a2b;krispy;S
04de1c7605c38537;luminex;C
0526754e8a4dfadf;allay;S
05385c697a9294fa;prestige;S
05aa98d4f0c8d0dc;corz;S
065ff3e4eea5ef8f;prestige;C
07d89fde69ff99bc;noble;C
07e67174213d9ac9;preacher;C
086b7414264b53a2;virgin;C
094e284ffc184361;sober;S
0a27f8f9f9993ecd;clarity;C
0b326cb9ba06bd47;soup;S
0b7bf5aafa26221b;amethyst;C
0d4c3de5007d9a1b;gothaj;C
0d8bcae7d13ad967;supreme;C
0eb48cf5fa608cc3;rush;C
0f6b6ba4d43899b7;larp;C
0fc4de8d79437272;larp;C
11010252c93698e0;fake;S
117671b477ce678d;phantom;C
11c85e6f94566d87;asteria;C
1276690e7b4e1c53;cube;C
13366e4dd2af2c47;kryzel;C
1391a67bb4b61930;clarity;C
151c1bcb25ceb612;krispy;S
16c3c2db187ebad7;kyino;C
19793a36fb851b40;opal;C
1a290202039986c9;yepestein;C
1a2e0a5fa70dbc89;prestige;C
1bf8111d1c6f2bd5;eclipse;C
1c8715ae0fd0ee6b;ravenb;C
1d834b9ff847ae64;kozy;C
1dc76f4286fc7fa1;biggie;C
1e451331bab7f162;frost;S
1fd7c52b64892a3b;argon;C
1fe068e018efaf65;zelith;C
202517ec094f13f8;lucid;C
2155d4efdf64df26;matrix;C
218a6fb34a75d6a9;skullhack;C
22137a7f39a0a327;corz;C
22d3766eb8c9d2c6;virgin;C
23133a9c1a5fd21b;ravenb;C
254ae499a7c253d3;vie;C
2679291b531d726b;frost;S
26eece8c68936a06;vodistrike;C
2780234ff700ca9c;charizard;C
2843d78e8f6fb90e;ravenb;C
28b8bfa1195f81d6;epitaph;C
28d4bf844c521a6a;larp;C
29cea1720479b5e7;clarity;C
2a2f830eb7bf11b6;core;C
2a427b930a0af1d8;exit;C
2abbb9ac6e625d89;lyriccord;S
2bb11c092e5213e8;winter;C
2bf255e03f95aa18;celeste;S
2c1e516c0acd7f26;kryptonavengersaddon;S
2c20abb2eac3b79c;zyron;S
2c71e66134a3bb13;scrim;C
2e21143cb4f5d6b3;198macros;C
2f00fb465064d1f7;kevinsmacro;C
3146489fc5a55b4e;temple;C
316d5e04794fa931;flap;C
31b0d82980869d1c;november;C
32af2f16f1b4449a;motionclient;C
32b32fde7fb93b66;prestige;C
3312afb962411005;nova;S
3323afad8cef2774;bassa;C
340210233dac14ad;sloth;C
340ea6e268d82eca;wimpy;C
34296d8944ab351b;virgin;C
36368f2fcd0c1d33;zdebug;S
363ff0463c96e3c5;icelium;C
368ce0604311c06b;goldium;C
36967b3d36eecfbe;tellybridge;C
36bcf6c05a6b167a;masaki;C
375d63f4a90a1156;light;C
38379b4f313eee0b;atani;C
38754a3e08b71c8a;nuxor;C
389628a8810f0650;grim;C
38c154c61f07c3f9;plutora;C
38ecf94ef796f367;pokenda;C
3a0771b367dd2a12;water;C
3a695e18bff1e5b3;hydra;C
3bf932057d6ac564;francium;C
3c98b26ec33bf459;orchard;C
3d0073ac5b85a0d7;grim;C
3de2d182a33b2279;mochi;S
3df1c0b355dcccde;goobaa;C
3fce9352ff12fe3c;peak;C
40527eada8b9062f;67;C
40afba66139e2dd7;sriftclient;C
417d0e279570b183;krispy;S
41ed566cbc829113;mochi;C
4226bc637e55a6d9;fake;C
4329cc9bc77dc9ae;plutora;C
4351ad85ea13bf8e;frost;C
44eff65d73e82640;sky;C
4526338a5f1c124a;kryspi;C
46191385d788e1b7;22qq;C
468ebc2df2362835;blood;C
4691becfab20a7ae;exploitcore;C
46d64550c628ce82;sakurwa;C
470ba0d766c16c81;gypsyy;C
4869fdd085b193c5;mushroom;S
48b157195c9c596e;67;S
49d944fc2b7aa025;aurora;S
4a463356a20ad0b7;xenon;C
4b11d6f236b3a493;vie;C
4c5254ad80ccedb6;bands;C
4c7fc4a1c7fa2593;enjoyer;C
4d055e611161fb41;virgins;C
4d3b1b482073a2b4;ravenb;C
4d8311217ca75d0c;sakurwa;C
4f4648f89db35a64;goobaa;C
52f7f001c149c2a2;fabuls;C
5380012466b182c7;dqrkis;C
539ae618b8ba44f6;nexus;C
56000b960e8ceeb0;astral;C
561ad5086a15403e;essence;C
56b54d3b548a6bc0;silver;S
56b649f7d9430c6f;corz;C
56c84054f6114019;seraphin;C
57aae5a04ed01df7;67;C
57adb9b8cc629199;relog;C
57bc35b4e6395ff1;krispy;C
5a05981a430c86ad;temple;C
5ba41e4aa6f199c7;orchard;C
5bb67a1b2ffd08d9;frost;C
5d30a6276e652c6c;water;S
5eafc145776a9c09;virgin;S
5f5c1b4c38e3e6d5;zyron;C
606f3bc9ef86f3f0;gypsyy;C
60c465023872ec6d;zerio;C
60e666eab5943c80;bephax;C
611bdb3e9c6dfc9b;magic;C
61df9bc271ea6ef0;weed;C
6251f7f99e5f7af5;larp;C
64ae4dc18d3ff543;67;C
659a77893d1546cd;neverdies;C
65a0e6d786122001;nexon;S
65ead27b3e899ab3;tuff;C
67b4b66b33ed78c4;skid;C
67de0c3bd8f75ab3;krispy;C
67ebc45bb033a860;astraware;C
68181f1332607257;kvn;C
689eca50a58c2178;ventura;C
69dcfd7d90b4e956;odin;C
69f5b686f33e0598;meilaa;C
6a44eb34994cbd3c;astral;C
6a9516f07ed2edb0;water;C
6afbbdf2e106d897;dqrkis;C
6d3297a5ede151dd;fabuls;C
6ec924e3642dd382;ravenb;C
6ecc8f478aaf1af2;fake;C
6edf79b75a6303aa;mental;C
6f926958c2bab2d2;nyrex;C
6fb83c1ac2df98e8;ethane;C
70fb25740aea882c;nyrox;C
7218628d99a8b8d5;krispy;C
7278532611b601c3;noir;C
7288abf8fe5dcd08;larp;S
732c5b15498ba3bd;thorium;C
732f0120ec8a85e3;aurora;C
74c3351bbfa91526;water;C
76261250a0f92638;ravenb;C
763cbab67c99c4ea;krispy;C
769582b18fd5aa43;crz;C
76f5f4645d6dc3f1;purxiy;C
79045abd4ab66db2;code;S
79bfe5285757cabf;radon;C
7d931ae66548b57e;arc;C
7e1277f862203d7a;orchard;C
7fb7e4e9022580dd;fake;C
80b7ef657ae86506;water;S
81ad386a499ab9db;orchard;C
81b68d4a12a31d71;nexon;C
83382663c718817e;bromine;C
83af10c797065dc6;aspirah;C
83fa38945deef775;silver;C
8453f4a9c7b73ca3;water;S
848678b85ef1025e;sriftclient;C
8493122dada096cc;astralux;C
851389a54437f175;cherry;S
85afcac0168e4c51;gypsyy;C
862bbf678dca6b31;67;S
8733cbb204a7e1cc;thorium;C
87afb361c4db889f;neverbuy;C
89507f98c77e08cb;67;C
8966db29b78cc09f;bassa;S
8a8c37cac427f233;pulse;C
8ae0119728a22bba;rusherhack;C
8ae8993f722b5443;lunex;C
8b950e3d15793d11;slack;C
8deda8879d901c89;water;S
8e135e5f26e5779a;prestige;C
8f465fb46b250b31;ikea;C
8f594af1d567e628;ravenb;C
8faf9ebc7b5171ee;zenith;C
921de72e18bab013;swyzzy;C
922ddf5b17c8e83e;blood;C
925e9959c8f72da1;soup;C
92c541dbaee52087;67;S
935dd4456731d25f;polar;C
93d1cf88ab3533b0;boze;C
94c19d2f884899b1;fun;C
94d15295e9aff516;prestige;C
94e7d4365ddd7253;osmium;C
951bc514fd5e6a54;neptune;C
958fd560b89348a1;krystal;C
96ad5e1b048771e6;thin;C
978a8be77e735fbc;bagel;C
97d926985eec60da;grim;C
98cd4c7ae6bd3981;vanta;C
9a83f8bb06250bb5;swyzzy;S
9b641e6c0fb86679;vexon;C
9d0c726b2a7efe1a;anubis;S
9dbe3bdd8e57b7a2;pizza;C
9f18e787dc3f0c12;kozy;C
9f19d81fec059784;water;C
9f2684ed5bb689c7;water;C
9f41d91c4e377d96;dqrkis;C
9f6002ad6f101066;xenon;C
9f7ca491de69ba21;babo;C
9f8a7aae226a366d;diablox;C
a01cc6c3989a29f1;pulse;C
a0a276d410251d90;blood;C
a1d2e26c451be900;francium;C
a357b17b33fd84d5;wimpy;C
a368f5dbaf842d67;orchard;C
a3cb0dc3b576a40d;67;C
a515d5965eaa6d77;198macros;C
a587842c85ba72aa;4e;C
a5cf40317af03f52;bloody;C
a680fae582efec6a;nova;C
a6ff9a0c5ac8712d;neverdies;C
a8b4efe79c18787e;noxx;C
a8bce468071eee48;anubis;S
a8d7a339299a57ab;bloody;C
aaa49e076e59e292;cherry;C
ac46bc6158b580e4;67;C
ac5c5af621608198;tenacity;S
adf89d40aca805e3;aluminium;S
ae425b70b5a19ccb;matrix;C
ae61a5b73aeb57f7;moon;C
ae7bfbb1fd972320;zdebug;C
afc80ff5adedfa96;xenon;S
b04392438036b883;prestige;C
b224515d69fca726;zero;C
b2f086c2bc699125;astralux;C
b392cfe229033d34;goobaa;C
b47c356f1729bb2b;asteria;C
b56fdb0fdb73f4d4;bloom;C
b6bf09bbb8e2f79d;water;S
b747a429b6ba2664;anubis;S
b76ebaa6fe052937;corz;C
b80093484e8bccfe;amethyst;C
b8e1e9bd5758b0b7;lumi;S
b93a4a0e2d0a8254;calcium;C
bcba09323107efc7;tundra;C
bceb3f85ef1a00e8;valiant;C
be10be03e8e8a0eb;grandline;C
bf66e01e7ebefd74;frost;C
bfda535b81bf916a;kryptonavengersaddon;C
c0c7ba829304d2ed;water;C
c10ec9a34a3b50cb;astraware;C
c1b66650e385964e;r3mu;C
c23c2e643a38db53;north;S
c27c9f35d601e4f3;neon;C
c2f4944cb3f32efa;astraware;C
c3d5b514c017ff09;ravenb;C
c42f982415ada255;visual;C
c5259f9ffee4bbe2;anubis;C
c54bd2f704af5b0b;lyriccord;C
c5bd1662e184473e;winter;C
c5fdce61419851ca;breeze;C
c772a9305293f2a3;orchard;C
c7840c62ce7ceb77;4e;C
c9922484f81f631f;astral;C
ca363344660fcf9a;xynis;C
caa5df2c54aea6fd;base;C
cadcf2d7fcb6a888;code;C
ce27de54b26258c3;thorium;C
cef0c77eacdeebed;thunderhack;C
cf78d40fa555dad9;p3nis;C
cf8c40473d80d69c;water;C
cf943c142c1f4579;opium;C
d03980c9b4f8d2cf;apexx;C
d0461958a4e2824e;allay;C
d2060fee2a6c5be9;frost;C
d30af52f0b3ac462;grandline;C
d32fb9e1342ae4b1;sakurwa;C
d3c0e1127cd2dc6c;zyron;C
d3db55ed534139f5;nexon;C
d6d80a9f0ddfb787;virgins;C
d713dbbf7f010273;orchard;C
d749d5b8183a81f2;arua;C
d7fc755533b177fc;goobaa;S
d80cad1e25111297;odin;S
d84fd1e4f9c67f25;ravenb;C
d88b267ae103637a;night;C
d936949295759e72;larp;C
d9afcd46fc7cee13;cake;C
d9efa5db9bf647e9;pulse;C
daa9b3abddb4b535;arua;C
db0e755a83c5703f;thorium;C
dc148041d8976ad6;temple;C
dc7726dcf46aa6dc;echo;S
dd1c9888478ad157;spooky;C
df368e1dc32f41a6;core;C
df3fc9f9c0434aad;nox;C
e1d5e75aac221f03;temple;C
e21b524a34ee233b;zenns;C
e2adabf290e0af47;echo;C
e2e63f9ea2ccad16;dqrkis;C
e3363af43010ea5f;crz;C
e5ce3a555833ac89;matrix;C
e60968d360d57e8c;anubis;C
e726699344ade3e4;aurora;C
e786a4e75a6e58dc;boffo;C
e81b58b43febba0d;xenon;C
e846394eedc91aba;xiaoli;C
e9192cbc476dc099;67;S
e91b7aafa2542442;dqrkis;C
ea10600c522b75cd;bloom;C
ec6dd7e50772aff8;clutch;C
ee3bfa3a0cdc83e5;prestige;C
ef80b37970496891;prestige;S
efa8cf31258913aa;neverdebug;C
f02daa81c831e353;4e;C
f1a203a42a2b80f9;virgin;C
f485c26a44351011;sped;C
f49adef64707e0ab;apexx;S
f523c0dfafe0dc5c;helios;C
f52ca59ad59b8b43;rasty;C
f7a8991ed54c6d6d;astroline;C
f81521a5b686d04d;cherry;C
f84d55f979bf4d1a;plutora;C
fbc0220b61c0f729;noxx;C
fc0fc3d120b3cdc9;larp;C
fceedbe41605591d;dqrkis;C
fcf06d8848621876;berlin;C
febb5dcbab28e284;enjoyer;C
ff05b9b043da8266;nyrex;C
ff12d64ad162f233;virgins;C
ff55be9439b0424d;icelium;S
ff56f55662062990;p3nis;S
4aa2380284da6fb5;doomsday;C
'@

$fenetre = @'
<Window
        xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Elysia SS" Width="1180" Height="760" MinWidth="980" MinHeight="620"
        WindowStartupLocation="CenterScreen" Background="#101318" Foreground="#E7EAEE"
        FontFamily="Segoe UI" FontSize="13">
    <Window.Resources>
        <Color x:Key="Bg0C">#101318</Color>
        <SolidColorBrush x:Key="Bg0" Color="#101318"/>
        <SolidColorBrush x:Key="Bg1" Color="#161A20"/>
        <SolidColorBrush x:Key="Bg2" Color="#1D222A"/>
        <SolidColorBrush x:Key="Bg3" Color="#262C36"/>
        <SolidColorBrush x:Key="Line" Color="#2A303A"/>
        <SolidColorBrush x:Key="Text" Color="#E7EAEE"/>
        <SolidColorBrush x:Key="Muted" Color="#8A92A0"/>
        <SolidColorBrush x:Key="Accent" Color="#C6F24E"/>
        <SolidColorBrush x:Key="AccentHover" Color="#D6FA72"/>
        <SolidColorBrush x:Key="High" Color="#FF5C57"/>
        <SolidColorBrush x:Key="Medium" Color="#FFA23A"/>
        <SolidColorBrush x:Key="Low" Color="#C8B87A"/>
        <SolidColorBrush x:Key="Info" Color="#6C7380"/>
        <FontFamily x:Key="Display">Bahnschrift, Segoe UI</FontFamily>
        <FontFamily x:Key="Mono">Cascadia Mono, Consolas</FontFamily>
        <Style TargetType="Button">
            <Setter Property="Foreground" Value="{StaticResource Text}"/>
            <Setter Property="Background" Value="{StaticResource Bg2}"/>
            <Setter Property="BorderBrush" Value="{StaticResource Line}"/>
            <Setter Property="Padding" Value="14,8"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="B" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1" CornerRadius="6" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="B" Property="Background" Value="{StaticResource Bg3}"/></Trigger>
                            <Trigger Property="IsEnabled" Value="False"><Setter TargetName="B" Property="Opacity" Value="0.4"/></Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
        <Style x:Key="Primary" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
            <Setter Property="Foreground" Value="#101318"/>
            <Setter Property="Background" Value="{StaticResource Accent}"/>
            <Setter Property="BorderBrush" Value="{StaticResource Accent}"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="B" Background="{TemplateBinding Background}" CornerRadius="6" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="B" Property="Background" Value="{StaticResource AccentHover}"/></Trigger>
                            <Trigger Property="IsEnabled" Value="False"><Setter TargetName="B" Property="Opacity" Value="0.35"/></Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
        <Style x:Key="Chip" TargetType="ToggleButton">
            <Setter Property="Foreground" Value="{StaticResource Muted}"/>
            <Setter Property="Padding" Value="10,4"/>
            <Setter Property="Margin" Value="0,0,6,0"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="ToggleButton">
                        <Border x:Name="B" BorderBrush="{StaticResource Line}" BorderThickness="1" CornerRadius="3" Padding="{TemplateBinding Padding}" Background="Transparent">
                            <ContentPresenter/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsChecked" Value="True">
                                <Setter TargetName="B" Property="Background" Value="{StaticResource Bg3}"/>
                                <Setter TargetName="B" Property="BorderBrush" Value="{StaticResource Muted}"/>
                                <Setter Property="Foreground" Value="{StaticResource Text}"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
        <Style x:Key="Nav" TargetType="RadioButton">
            <Setter Property="Foreground" Value="{StaticResource Muted}"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="FontSize" Value="14"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="RadioButton">
                        <Grid x:Name="G" Background="Transparent" Height="38">
                            <Rectangle x:Name="Bar" Width="3" HorizontalAlignment="Left" Fill="{StaticResource Accent}" Visibility="Collapsed"/>
                            <ContentPresenter VerticalAlignment="Center" Margin="22,0,0,0"/>
                        </Grid>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="G" Property="Background" Value="{StaticResource Bg2}"/></Trigger>
                            <Trigger Property="IsChecked" Value="True">
                                <Setter TargetName="Bar" Property="Visibility" Value="Visible"/>
                                <Setter TargetName="G" Property="Background" Value="{StaticResource Bg2}"/>
                                <Setter Property="Foreground" Value="{StaticResource Text}"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
        <Style TargetType="TextBox">
            <Setter Property="Background" Value="{StaticResource Bg2}"/>
            <Setter Property="Foreground" Value="{StaticResource Text}"/>
            <Setter Property="BorderBrush" Value="{StaticResource Line}"/>
            <Setter Property="CaretBrush" Value="{StaticResource Accent}"/>
            <Setter Property="Padding" Value="8,6"/>
        </Style>
        <Style TargetType="PasswordBox">
            <Setter Property="Background" Value="{StaticResource Bg2}"/>
            <Setter Property="Foreground" Value="{StaticResource Text}"/>
            <Setter Property="BorderBrush" Value="{StaticResource Line}"/>
            <Setter Property="CaretBrush" Value="{StaticResource Accent}"/>
            <Setter Property="Padding" Value="8,6"/>
        </Style>
        <Style TargetType="CheckBox">
            <Setter Property="Foreground" Value="{StaticResource Text}"/>
        </Style>
        <Style TargetType="ProgressBar">
            <Setter Property="Foreground" Value="{StaticResource Accent}"/>
            <Setter Property="Background" Value="{StaticResource Bg2}"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Height" Value="3"/>
        </Style>
        <Style x:Key="Grid" TargetType="DataGrid">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Foreground" Value="{StaticResource Text}"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="GridLinesVisibility" Value="None"/>
            <Setter Property="HeadersVisibility" Value="Column"/>
            <Setter Property="AutoGenerateColumns" Value="False"/>
            <Setter Property="IsReadOnly" Value="True"/>
            <Setter Property="CanUserAddRows" Value="False"/>
            <Setter Property="SelectionMode" Value="Single"/>
            <Setter Property="RowBackground" Value="Transparent"/>
            <Setter Property="AlternatingRowBackground" Value="Transparent"/>
            <Setter Property="RowHeaderWidth" Value="0"/>
            <Setter Property="VerticalScrollBarVisibility" Value="Auto"/>
            <Setter Property="EnableRowVirtualization" Value="True"/>
            <Setter Property="ColumnHeaderStyle">
                <Setter.Value>
                    <Style TargetType="DataGridColumnHeader">
                        <Setter Property="Background" Value="{StaticResource Bg0}"/>
                        <Setter Property="Foreground" Value="{StaticResource Muted}"/>
                        <Setter Property="BorderBrush" Value="{StaticResource Line}"/>
                        <Setter Property="BorderThickness" Value="0,0,0,1"/>
                        <Setter Property="Padding" Value="10,8"/>
                        <Setter Property="FontSize" Value="11"/>
                    </Style>
                </Setter.Value>
            </Setter>
            <Setter Property="CellStyle">
                <Setter.Value>
                    <Style TargetType="DataGridCell">
                        <Setter Property="BorderThickness" Value="0"/>
                        <Setter Property="Padding" Value="10,6"/>
                        <Setter Property="Foreground" Value="{StaticResource Text}"/>
                        <Setter Property="Template">
                            <Setter.Value>
                                <ControlTemplate TargetType="DataGridCell">
                                    <Border Padding="{TemplateBinding Padding}" Background="{TemplateBinding Background}"><ContentPresenter VerticalAlignment="Center"/></Border>
                                </ControlTemplate>
                            </Setter.Value>
                        </Setter>
                    </Style>
                </Setter.Value>
            </Setter>
            <Setter Property="RowStyle">
                <Setter.Value>
                    <Style TargetType="DataGridRow">
                        <Setter Property="BorderThickness" Value="0,0,0,1"/>
                        <Setter Property="BorderBrush" Value="{StaticResource Bg1}"/>
                        <Style.Triggers>
                            <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="{StaticResource Bg1}"/></Trigger>
                            <Trigger Property="IsSelected" Value="True"><Setter Property="Background" Value="{StaticResource Bg3}"/></Trigger>
                        </Style.Triggers>
                    </Style>
                </Setter.Value>
            </Setter>
        </Style>
    </Window.Resources>
    <Grid>
        <Grid.ColumnDefinitions><ColumnDefinition Width="208"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
        <Grid Background="{StaticResource Bg1}">
            <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
            <StackPanel Margin="22,24,16,22">
                <TextBlock Text="Elysia SS" FontFamily="{StaticResource Display}" FontSize="22" FontWeight="SemiBold"/>
                <TextBlock Text="Contr&#xF4;le anti-triche Minecraft" Foreground="{StaticResource Muted}" FontSize="11.5" Margin="0,2,0,0"/>
                <Border Background="{StaticResource Accent}" CornerRadius="2" Padding="6,2" HorizontalAlignment="Left" Margin="0,12,0,0">
                    <TextBlock Text="LECTURE SEULE" FontSize="10" FontWeight="Bold" Foreground="#101318"/>
                </Border>
            </StackPanel>
            <StackPanel Grid.Row="1" Margin="0,8,0,0">
                <RadioButton x:Name="NavResults" Style="{StaticResource Nav}" GroupName="nav" IsChecked="True" Content="R&#xE9;sultats"/>
                <RadioButton x:Name="NavInstances" Style="{StaticResource Nav}" GroupName="nav" Content="Instances Minecraft"/>
                <RadioButton x:Name="NavLive" Style="{StaticResource Nav}" GroupName="nav" Content="Surveillance live"/>
                <RadioButton x:Name="NavHistory" Style="{StaticResource Nav}" GroupName="nav" Content="Historique"/>
                <RadioButton x:Name="NavLog" Style="{StaticResource Nav}" GroupName="nav" Content="Journal du scan"/>
                <RadioButton x:Name="NavSend" Style="{StaticResource Nav}" GroupName="nav" Content="Envoi au Discord"/>
            </StackPanel>
            <StackPanel Grid.Row="2" Margin="22,0,16,22">
                <TextBlock x:Name="AdminText" TextWrapping="Wrap" FontSize="11.5" Foreground="{StaticResource Muted}"/>
                <Button x:Name="AdminBtn" Content="Relancer en administrateur" Margin="0,8,0,0" Padding="10,6" FontSize="11.5"/>
            </StackPanel>
        </Grid>
        <Grid Grid.Column="1">
            <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
            <Grid Margin="32,26,32,18">
                <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
                <TextBlock x:Name="ScoreText" Text="&#x2013;" FontFamily="{StaticResource Display}" FontSize="64" FontWeight="SemiBold" Margin="0,-10,22,0" VerticalAlignment="Top"/>
                <StackPanel Grid.Column="1" VerticalAlignment="Center">
                    <TextBlock x:Name="VerdictText" Text="Aucun scan lanc&#xE9;" FontFamily="{StaticResource Display}" FontSize="22"/>
                    <TextBlock x:Name="SummaryText" Text="Le scan lit le PC sans rien modifier. Compte une &#xE0; deux minutes." Foreground="{StaticResource Muted}" Margin="0,4,0,0" TextWrapping="Wrap"/>
                    <TextBlock x:Name="ElysiaText" Foreground="{StaticResource Text}" Margin="0,6,0,0" TextWrapping="Wrap"/>
                </StackPanel>
                <StackPanel Grid.Column="2" Orientation="Horizontal" VerticalAlignment="Top">
                    <Button x:Name="CopyBtn" Content="Copier" IsEnabled="False" Margin="0,0,8,0"/>
                    <Button x:Name="ExportBtn" Content="Exporter" IsEnabled="False" Margin="0,0,8,0"/>
                    <Button x:Name="ScanBtn" Style="{StaticResource Primary}" Content="Lancer le scan" Padding="20,8"/>
                </StackPanel>
            </Grid>
            <StackPanel Grid.Row="1" Margin="32,0,32,0">
                <ProgressBar x:Name="Busy" IsIndeterminate="True" Visibility="Hidden"/>
                <TextBlock x:Name="StatusText" Foreground="{StaticResource Muted}" FontSize="11.5" Margin="0,6,0,8" Text=" "/>
                <Rectangle Height="1" Fill="{StaticResource Line}"/>
            </StackPanel>
            <Grid Grid.Row="2">
                <Grid x:Name="PanelResults" Margin="32,14,32,24">
                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                    <Grid Margin="0,0,0,10">
                        <StackPanel Orientation="Horizontal">
                            <ToggleButton x:Name="ChipHigh" Style="{StaticResource Chip}" Content="Cheat connu" IsChecked="True"/>
                            <ToggleButton x:Name="ChipMed" Style="{StaticResource Chip}" Content="&#xC0; v&#xE9;rifier" IsChecked="True"/>
                            <ToggleButton x:Name="ChipLow" Style="{StaticResource Chip}" Content="Faible" IsChecked="True"/>
                            <ToggleButton x:Name="ChipInfo" Style="{StaticResource Chip}" Content="Info" IsChecked="True"/>
                        </StackPanel>
                        <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
                            <TextBlock Text="Rechercher" Foreground="{StaticResource Muted}" VerticalAlignment="Center" Margin="0,0,10,0" FontSize="11.5"/>
                            <TextBox x:Name="SearchBox" Width="240"/>
                        </StackPanel>
                    </Grid>
                    <DataGrid x:Name="ResultsGrid" Grid.Row="1" Style="{StaticResource Grid}">
                        <DataGrid.Columns>
                            <DataGridTextColumn Header="HEURE" Binding="{Binding Time}" Width="130"/>
                            <DataGridTemplateColumn Header="NIVEAU" Width="84">
                                <DataGridTemplateColumn.CellTemplate><DataTemplate><TextBlock Text="{Binding Sev}" Foreground="{Binding SevBrush}" FontWeight="SemiBold"/></DataTemplate></DataGridTemplateColumn.CellTemplate>
                            </DataGridTemplateColumn>
                            <DataGridTextColumn Header="MODULE" Binding="{Binding Module}" Width="190"/>
                            <DataGridTextColumn Header="CONSTAT" Binding="{Binding Title}" Width="*"/>
                        </DataGrid.Columns>
                    </DataGrid>
                    <Grid Grid.Row="2" Margin="0,10,0,0">
                        <TextBox x:Name="DetailBox" IsReadOnly="True" TextWrapping="Wrap" Height="86" FontFamily="{StaticResource Mono}" FontSize="12" VerticalScrollBarVisibility="Auto" Text="S&#xE9;lectionne une ligne pour voir la preuve brute (chemin, hash, date)."/>
                        <Button x:Name="Auto1" Content="Copier la preuve" HorizontalAlignment="Right" VerticalAlignment="Top" Margin="0,6,18,0" Padding="8,3" FontSize="11"/>
                    </Grid>
                </Grid>
                <Grid x:Name="PanelInstances" Margin="32,14,32,24" Visibility="Collapsed">
                    <DataGrid x:Name="InstancesGrid" Style="{StaticResource Grid}">
                        <DataGrid.Columns>
                            <DataGridTextColumn Header="LAUNCHER" Binding="{Binding Launcher}" Width="230"/>
                            <DataGridTextColumn Header="DOSSIER" Binding="{Binding Path}" Width="*"/>
                        </DataGrid.Columns>
                    </DataGrid>
                </Grid>
                <Grid x:Name="PanelLive" Margin="32,14,32,24" Visibility="Collapsed">
                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
                    <StackPanel Margin="0,0,0,12">
                        <StackPanel Orientation="Horizontal">
                            <Button x:Name="LiveBtn" Style="{StaticResource Primary}" Content="D&#xE9;marrer la surveillance"/>
                            <TextBlock x:Name="LiveStatus" VerticalAlignment="Center" Margin="16,0,0,0" Foreground="{StaticResource Muted}" Text="Arr&#xEA;t&#xE9;e."/>
                        </StackPanel>
                        <TextBlock Foreground="{StaticResource Muted}" TextWrapping="Wrap" Margin="0,10,0,0"
                                   Text="Pendant le partage d'&#xE9;cran : nouveaux processus, DLL charg&#xE9;es dans Java, m&#xE9;moire du jeu toutes les 30 s, et fichiers .jar/.exe cr&#xE9;&#xE9;s, supprim&#xE9;s ou renomm&#xE9;s dans les mods, Downloads et Bureau (seulement les .jar dans Temp). Seul ce qui change apr&#xE8;s le d&#xE9;marrage est signal&#xE9;. Lance d'abord un scan."/>
                    </StackPanel>
                    <DataGrid x:Name="LiveGrid" Grid.Row="1" Style="{StaticResource Grid}">
                        <DataGrid.Columns>
                            <DataGridTextColumn Header="HEURE" Binding="{Binding Time}" Width="130"/>
                            <DataGridTemplateColumn Header="NIVEAU" Width="84">
                                <DataGridTemplateColumn.CellTemplate><DataTemplate><TextBlock Text="{Binding Sev}" Foreground="{Binding SevBrush}" FontWeight="SemiBold"/></DataTemplate></DataGridTemplateColumn.CellTemplate>
                            </DataGridTemplateColumn>
                            <DataGridTextColumn Header="CONSTAT" Binding="{Binding Title}" Width="300"/>
                            <DataGridTextColumn Header="PREUVE" Binding="{Binding Evidence}" Width="*"/>
                        </DataGrid.Columns>
                    </DataGrid>
                </Grid>
                <Grid x:Name="PanelHistory" Margin="32,14,32,24" Visibility="Collapsed">
                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
                    <TextBlock Foreground="{StaticResource Muted}" Margin="0,0,0,10" Text="Tout ce qui a &#xE9;t&#xE9; d&#xE9;tect&#xE9; depuis l'ouverture de l'outil (scans et surveillance), le plus r&#xE9;cent en haut. Vid&#xE9; &#xE0; la fermeture, rien n'est enregistr&#xE9; sur le disque."/>
                    <DataGrid x:Name="HistoryGrid" Grid.Row="1" Style="{StaticResource Grid}">
                        <DataGrid.Columns>
                            <DataGridTextColumn Header="D&#xC9;TECT&#xC9; &#xC0;" Binding="{Binding SeenText}" Width="100"/>
                            <DataGridTemplateColumn Header="NIVEAU" Width="84">
                                <DataGridTemplateColumn.CellTemplate><DataTemplate><TextBlock Text="{Binding Sev}" Foreground="{Binding SevBrush}" FontWeight="SemiBold"/></DataTemplate></DataGridTemplateColumn.CellTemplate>
                            </DataGridTemplateColumn>
                            <DataGridTextColumn Header="MODULE" Binding="{Binding Module}" Width="170"/>
                            <DataGridTextColumn Header="CONSTAT" Binding="{Binding Title}" Width="*"/>
                        </DataGrid.Columns>
                    </DataGrid>
                </Grid>
                <Grid x:Name="PanelLog" Margin="32,14,32,24" Visibility="Collapsed">
                    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
                    <StackPanel Margin="0,0,0,10">
                        <TextBlock Foreground="{StaticResource Muted}" TextWrapping="Wrap" Text="Ce qu'a fait chaque module, sa dur&#xE9;e et ses erreurs. Rien n'est &#xE9;crit sur le disque : copie ce texte pour le staff si un module a &#xE9;chou&#xE9;."/>
                        <Button x:Name="Auto2" Content="Copier le journal" HorizontalAlignment="Left" Margin="0,8,0,0" Padding="10,5"/>
                    </StackPanel>
                    <TextBox x:Name="LogBox" Grid.Row="1" IsReadOnly="True" TextWrapping="Wrap" FontFamily="{StaticResource Mono}" FontSize="11.5" VerticalScrollBarVisibility="Auto" AcceptsReturn="True"/>
                </Grid>
                <ScrollViewer x:Name="PanelSend" Margin="32,14,32,24" Visibility="Collapsed" VerticalScrollBarVisibility="Auto">
                    <StackPanel MaxWidth="720" HorizontalAlignment="Left">
                        <TextBlock Text="Envoyer le rapport au staff" FontFamily="{StaticResource Display}" FontSize="20"/>
                        <TextBlock Foreground="{StaticResource Muted}" TextWrapping="Wrap" Margin="0,6,0,16"
                                   Text="Rien n'est envoy&#xE9; tant que tu n'as pas cliqu&#xE9; sur le bouton ci-dessous. Le message contient le r&#xE9;sum&#xE9; affich&#xE9; plus bas, plus le rapport complet en fichier HTML (chemins de fichiers inclus). L'envoi ne part que vers discord.com."/>
                        <StackPanel x:Name="WebhookPanel">
                            <TextBlock Text="Webhook Discord" Foreground="{StaticResource Muted}" FontSize="11.5"/>
                            <PasswordBox x:Name="WebhookBox" Margin="0,4,0,12"/>
                        </StackPanel>
                        <TextBlock x:Name="WebhookFixed" Visibility="Collapsed" Margin="0,0,0,14" Foreground="{StaticResource Text}" TextWrapping="Wrap"
                                   Text="Destination : le salon Discord du staff Elysia. L'adresse est int&#xE9;gr&#xE9;e &#xE0; l'outil et n'est pas affich&#xE9;e."/>
                        <TextBlock Text="Note (pseudo du joueur, staff, ticket)" Foreground="{StaticResource Muted}" FontSize="11.5"/>
                        <TextBox x:Name="NoteBox" Margin="0,4,0,16" MaxLength="80"/>
                        <TextBlock Text="Aper&#xE7;u de ce qui sera envoy&#xE9;" Foreground="{StaticResource Muted}" FontSize="11.5"/>
                        <TextBox x:Name="PreviewBox" IsReadOnly="True" TextWrapping="Wrap" Height="210" Margin="0,4,0,16" FontFamily="{StaticResource Mono}" FontSize="11.5" VerticalScrollBarVisibility="Auto"/>
                        <CheckBox x:Name="SendConsent" Content="Le joueur est d'accord pour envoyer ce rapport au staff." Margin="0,0,0,12"/>
                        <StackPanel Orientation="Horizontal">
                            <Button x:Name="SendBtn" Style="{StaticResource Primary}" Content="Envoyer au Discord" IsEnabled="False"/>
                            <TextBlock x:Name="SendStatus" VerticalAlignment="Center" Margin="16,0,0,0" TextWrapping="Wrap"/>
                        </StackPanel>
                    </StackPanel>
                </ScrollViewer>
            </Grid>
        </Grid>
        <Grid x:Name="Consent" Grid.ColumnSpan="2" Background="#101318" Panel.ZIndex="10">
            <Border Background="{StaticResource Bg1}" BorderBrush="{StaticResource Line}" BorderThickness="1" CornerRadius="10" Padding="36,32" Width="600" VerticalAlignment="Center" HorizontalAlignment="Center">
                <StackPanel>
                    <TextBlock Text="Avant de lancer le scan" FontFamily="{StaticResource Display}" FontSize="26"/>
                    <TextBlock TextWrapping="Wrap" Margin="0,12,0,0" Foreground="{StaticResource Muted}"
                               Text="Cet outil cherche des logiciels de triche sur Minecraft pour le serveur elysiasmp. Pendant le scan, il lit :"/>
                    <TextBlock TextWrapping="Wrap" Margin="0,10,0,0" LineHeight="22"
                               Text="&#x2022;  les dossiers Minecraft et les launchers install&#xE9;s : mods, logs de connexion&#10;&#x2022;  Downloads, Bureau, Documents, cl&#xE9;s USB, corbeille, fichiers r&#xE9;cents et dossier Temp : le contenu des .jar et .zip, et le nom du site d'o&#xF9; vient un fichier&#10;&#x2022;  l'historique d'ex&#xE9;cution de Windows : Prefetch, registre, journal USN&#10;&#x2022;  les processus en cours, les programmes qui acc&#xE8;dent au jeu, les DLL de Java et la m&#xE9;moire du jeu&#10;&#x2022;  les exclusions et d&#xE9;tections de l'antivirus Windows, les renommages de fichiers, et si un site de triche connu a &#xE9;t&#xE9; contact&#xE9; (les autres sites ne sont jamais affich&#xE9;s)"/>
                    <TextBlock TextWrapping="Wrap" Margin="0,16,0,0"
                               Text="Windows va te demander les droits administrateur : ils servent uniquement &#xE0; lire Prefetch, le journal USN et la m&#xE9;moire de Java, pas &#xE0; modifier quoi que ce soit. Il ne modifie, ne supprime et n'installe rien. Pendant le scan, seule l'empreinte SHA-1 de chaque mod (aucun nom, chemin ni donn&#xE9;e personnelle) est envoy&#xE9;e &#xE0; api.modrinth.com pour reconna&#xEE;tre les mods l&#xE9;gitimes. Si cette version contient l'adresse du salon du staff (non affich&#xE9;e), le rapport complet leur est envoy&#xE9; automatiquement &#xE0; la fin du scan ; sinon rien ne quitte ce PC tant que tu n'as pas cliqu&#xE9; sur &#xAB; Envoyer au Discord &#xBB;. Le code source est public : tu peux le lire avant de continuer."/>
                    <CheckBox x:Name="ConsentCheck" Margin="0,22,0,0" Content="J'ai lu ce qui pr&#xE9;c&#xE8;de et j'accepte le scan."/>
                    <Button x:Name="ConsentBtn" Style="{StaticResource Primary}" Content="Continuer" IsEnabled="False" HorizontalAlignment="Left" Margin="0,18,0,0" Padding="22,9"/>
                </StackPanel>
            </Border>
        </Grid>
    </Grid>
</Window>
'@

$moteur = @'
using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Permissions;
using System.Security.Principal;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using System.Xml.Linq;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using SsTool.Core;

namespace System
{
	public struct Index
	{
		private readonly int v;

		private readonly bool end;

		public Index(int value, bool fromEnd = false)
		{
			v = value;
			end = fromEnd;
		}

		public int GetOffset(int length)
		{
			if (!end)
				return v;
			return length - v;
		}

		public static implicit operator Index(int i)
		{
			return new Index(i);
		}
	}
	public struct Range
	{
		private readonly Index s;

		private readonly Index e;

		public Index Start
		{
			get
			{
				return s;
			}
		}

		public Index End
		{
			get
			{
				return e;
			}
		}

		public Range(Index start, Index end)
		{
			s = start;
			e = end;
		}

		public static Range StartAt(Index i)
		{
			return new Range(i, new Index(0, true));
		}

		public static Range EndAt(Index i)
		{
			return new Range(new Index(0), i);
		}
	}
	public struct Span<T>
	{
		public readonly T[] A;

		public readonly int O;

		public readonly int N;

		public int Length
		{
			get
			{
				return N;
			}
		}

		public T this[int i]
		{
			get
			{
				return A[O + i];
			}
			set
			{
				A[O + i] = value;
			}
		}

		public Span(T[] a, int o, int n)
		{
			A = a;
			O = o;
			N = n;
		}
	}
	public struct ReadOnlySpan<T>
	{
		public readonly T[] A;

		public readonly int O;

		public readonly int N;

		public int Length
		{
			get
			{
				return N;
			}
		}

		public T this[int i]
		{
			get
			{
				return A[O + i];
			}
		}

		public ReadOnlySpan(T[] a, int o, int n)
		{
			A = a;
			O = o;
			N = n;
		}

		public ReadOnlySpan<T> Slice(int o, int n)
		{
			return new ReadOnlySpan<T>(A, O + o, n);
		}

		public static implicit operator ReadOnlySpan<T>(T[] a)
		{
			return new ReadOnlySpan<T>(a, 0, a.Length);
		}

		public static implicit operator ReadOnlySpan<T>(Span<T> s)
		{
			return new ReadOnlySpan<T>(s.A, s.O, s.N);
		}
	}
}
namespace System.Text.Json
{
	public enum JsonSerializerDefaults
	{
		General,
		Web
	}
	public sealed class JsonSerializerOptions
	{
		public readonly bool Web;

		public bool WriteIndented { get; set; }

		public JavaScriptEncoder Encoder { get; set; }

		public List<object> Converters { get; private set; }

		public JsonSerializerOptions()
		{
			Converters = new List<object>();
		}

		public JsonSerializerOptions(JsonSerializerDefaults d)
			: this()
		{
			Web = d == JsonSerializerDefaults.Web;
		}
	}
	public static class JsonSerializer
	{
		public static object Read(string json)
		{
			return new JavaScriptSerializer
			{
				MaxJsonLength = int.MaxValue
			}.DeserializeObject(json);
		}

		public static string Serialize(object o, JsonSerializerOptions opt = null)
		{
			StringBuilder stringBuilder = new StringBuilder();
			Write(stringBuilder, o, opt ?? new JsonSerializerOptions(), 0);
			return stringBuilder.ToString();
		}

		private static void Line(StringBuilder sb, JsonSerializerOptions opt, int depth)
		{
			if (opt.WriteIndented)
				sb.Append("\r\n").Append(' ', depth * 2);
		}

		private static void Write(StringBuilder sb, object o, JsonSerializerOptions opt, int depth)
		{
			if (o == null)
			{
				sb.Append("null");
				return;
			}
			if (o is string || o is Enum)
			{
				Quote(sb, o.ToString());
				return;
			}
			if (o is bool)
			{
				sb.Append(((bool)o) ? "true" : "false");
				return;
			}
			if (o is DateTimeOffset)
			{
				Quote(sb, ((DateTimeOffset)o).ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFFzzz", CultureInfo.InvariantCulture));
				return;
			}
			if (o is IFormattable)
			{
				sb.Append(((IFormattable)o).ToString(null, CultureInfo.InvariantCulture));
				return;
			}
			if (o is IEnumerable)
			{
				sb.Append('[');
				bool any2 = false;
				foreach (object x in (IEnumerable)o)
				{
					if (any2)
						sb.Append(',');
					any2 = true;
					Line(sb, opt, depth + 1);
					Write(sb, x, opt, depth + 1);
				}
				if (any2)
					Line(sb, opt, depth);
				sb.Append(']');
				return;
			}
			sb.Append('{');
			bool any = false;
			PropertyInfo[] properties = o.GetType().GetProperties(BindingFlags.Instance | BindingFlags.Public);
			foreach (PropertyInfo p in properties)
			{
				if (any)
					sb.Append(',');
				any = true;
				Line(sb, opt, depth + 1);
				Quote(sb, opt.Web ? (char.ToLowerInvariant(p.Name[0]) + p.Name.Substring(1)) : p.Name);
				sb.Append(opt.WriteIndented ? ": " : ":");
				Write(sb, p.GetValue(o, null), opt, depth + 1);
			}
			if (any)
				Line(sb, opt, depth);
			sb.Append('}');
		}

		private static void Quote(StringBuilder sb, string s)
		{
			sb.Append('"');
			foreach (char c in s)
			{
				if (c == '"' || c == '\\')
					sb.Append('\\').Append(c);
				else if (c < ' ' || char.IsSurrogate(c) || c == '\u2028' || c == '\u2029')
				{
					StringBuilder stringBuilder = sb.Append("\\u");
					int num = c;
					stringBuilder.Append(num.ToString("x4"));
				}
				else
				{
					sb.Append(c);
				}
			}
			sb.Append('"');
		}

		public static T Deserialize<T>(string json, JsonSerializerOptions opt)
		{
			return (T)Make(Read(json), typeof(T));
		}

		private static object Make(object v, Type t)
		{
			if (v == null)
				return null;
			if (t.IsEnum)
				return Enum.Parse(t, (string)v, true);
			if (t.IsArray)
			{
				object[] src = (object[])v;
				Array a = Array.CreateInstance(t.GetElementType(), src.Length);
				for (int i = 0; i < src.Length; i++)
				{
					a.SetValue(Make(src[i], t.GetElementType()), i);
				}
				return a;
			}
			Dictionary<string, object> d = v as Dictionary<string, object>;
			if (d == null)
				return Convert.ChangeType(v, t);
			ConstructorInfo constructorInfo = t.GetConstructors().OrderByDescending((ConstructorInfo x) => x.GetParameters().Length).First();
			return constructorInfo.Invoke(constructorInfo.GetParameters().Select(delegate(ParameterInfo p)
			{
				string text = d.Keys.FirstOrDefault((string x) => x.Equals(p.Name, StringComparison.OrdinalIgnoreCase));
				return (text != null) ? Make(d[text], p.ParameterType) : null;
			}).ToArray());
		}
	}
	public struct JsonProperty
	{
		public string Name { get; set; }
	}
	public sealed class JsonElement
	{
		private readonly object v;

		public JsonElement this[int i]
		{
			get
			{
				return new JsonElement(((object[])v)[i]);
			}
		}

		public JsonElement(object value)
		{
			v = value;
		}

		public IEnumerable<JsonProperty> EnumerateObject()
		{
			return ((Dictionary<string, object>)v).Keys.Select(delegate(string k)
			{
				JsonProperty result = default(JsonProperty);
				result.Name = k;
				return result;
			});
		}

		public JsonElement GetProperty(string n)
		{
			return new JsonElement(((Dictionary<string, object>)v)[n]);
		}

		public IEnumerable<JsonElement> EnumerateArray()
		{
			return ((object[])v).Select((object x) => new JsonElement(x));
		}

		public string GetString()
		{
			return (string)v;
		}
	}
	public sealed class JsonDocument : IDisposable
	{
		public JsonElement RootElement { get; private set; }

		public static JsonDocument Parse(string s)
		{
			return new JsonDocument
			{
				RootElement = new JsonElement(JsonSerializer.Read(s))
			};
		}

		public static JsonDocument Parse(Stream s)
		{
			using (StreamReader r = new StreamReader(s, Encoding.UTF8))
				return Parse(r.ReadToEnd());
		}

		public void Dispose()
		{
		}
	}
}
namespace System.Text.Json.Serialization
{
	public sealed class JsonStringEnumConverter
	{
	}
}
namespace System.Text.Encodings.Web
{
	public sealed class JavaScriptEncoder
	{
		public static readonly JavaScriptEncoder UnsafeRelaxedJsonEscaping = new JavaScriptEncoder();
	}
}
namespace System.IO
{
	public sealed class EnumerationOptions
	{
		public bool RecurseSubdirectories { get; set; }

		public bool IgnoreInaccessible { get; set; }

		public int MaxRecursionDepth { get; set; }

		public FileAttributes AttributesToSkip { get; set; }
	}
}
namespace System.Collections.Generic
{
	public sealed class IReadOnlySet<T>
	{
		private readonly HashSet<T> s;

		private IReadOnlySet(HashSet<T> set)
		{
			s = set;
		}

		public bool Contains(T x)
		{
			return s.Contains(x);
		}

		public static implicit operator IReadOnlySet<T>(HashSet<T> set)
		{
			return new IReadOnlySet<T>(set);
		}
	}
	public sealed class ReferenceEqualityComparer : IEqualityComparer<object>
	{
		public static readonly ReferenceEqualityComparer Instance = new ReferenceEqualityComparer();

		bool IEqualityComparer<object>.Equals(object a, object b)
		{
			return a == b;
		}

		int IEqualityComparer<object>.GetHashCode(object o)
		{
			return o.GetHashCode();
		}
	}
}
namespace System.Runtime.CompilerServices
{
	public static class ArrayRange
	{
		public static T[] GetSubArray<T>(T[] a, Range r)
		{
			int s = r.Start.GetOffset(a.Length);
			T[] b = new T[r.End.GetOffset(a.Length) - s];
			Array.Copy(a, s, b, 0, b.Length);
			return b;
		}
	}
}
namespace SsTool
{
	public static class Path
	{
		public static string GetFileName(string p)
		{
			if (p != null)
				return p.Substring(p.LastIndexOfAny(new char[3] { '\\', '/', ':' }) + 1);
			return null;
		}

		public static string GetExtension(string p)
		{
			string j = GetFileName(p);
			if (j == null)
				return null;
			int i = j.LastIndexOf('.');
			if (i >= 0 && i != j.Length - 1)
				return j.Substring(i);
			return "";
		}

		public static string GetFileNameWithoutExtension(string p)
		{
			string j = GetFileName(p);
			if (j == null)
				return null;
			int i = j.LastIndexOf('.');
			if (i >= 0)
				return j.Substring(0, i);
			return j;
		}

		public static bool IsPathRooted(string p)
		{
			if (p != null)
			{
				if (p.Length <= 0 || (p[0] != '\\' && p[0] != '/'))
				{
					if (p.Length > 1 && p[1] == ':')
						return char.IsLetter(p[0]);
					return false;
				}
				return true;
			}
			return false;
		}

		public static string Combine(params string[] parts)
		{
			string r = "";
			foreach (string p in parts)
			{
				if (p == null)
					throw new ArgumentNullException("parts");
				if (p.Length != 0)
					r = ((r.Length == 0 || IsPathRooted(p)) ? p : ((r[r.Length - 1] == '\\' || r[r.Length - 1] == '/' || r[r.Length - 1] == ':') ? (r + p) : (r + "\\" + p)));
			}
			return r;
		}

		public static string GetDirectoryName(string p)
		{
			if (!string.IsNullOrEmpty(p))
				return System.IO.Path.GetDirectoryName(p);
			return null;
		}

		public static string GetFullPath(string p)
		{
			return System.IO.Path.GetFullPath(p);
		}

		public static string GetTempPath()
		{
			return System.IO.Path.GetTempPath();
		}

		public static string GetRelativePath(string from, string to)
		{
			string[] a = GetFullPath(from).TrimEnd('\\').Split('\\');
			string[] b = GetFullPath(to).TrimEnd('\\').Split('\\');
			int i;
			for (i = 0; i < a.Length && i < b.Length && a[i].Equals(b[i], StringComparison.OrdinalIgnoreCase); i++)
			{
			}
			if (i == 0)
				return to;
			string r = string.Join("\\", Enumerable.Repeat("..", a.Length - i).Concat(b.Skip(i)));
			if (r.Length != 0)
				return r;
			return ".";
		}

		internal static string Long(string p)
		{
			if (p.Length < 248 || p.Length <= 2 || p[1] != ':' || p[2] != '\\')
				return p;
			return "\\\\?\\" + p;
		}

		internal static string Short(string p)
		{
			if (!p.StartsWith("\\\\?\\", StringComparison.Ordinal))
				return p;
			return p.Substring(4);
		}
	}
	public static class File
	{
		[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
		private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);

		private static Stream Open(string p)
		{
			if (p.IndexOf(':', 2) < 0)
				return new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.Read);
			SafeFileHandle safeFileHandle = CreateFileW(Path.Long(p), 2147483648u, 1u, IntPtr.Zero, 3u, 0u, IntPtr.Zero);
			if (safeFileHandle.IsInvalid)
				throw new FileNotFoundException(p);
			return new System.IO.FileStream(safeFileHandle, FileAccess.Read);
		}

		public static Stream OpenRead(string p)
		{
			return Open(p);
		}

		public static bool Exists(string p)
		{
			if (p != null)
				return System.IO.File.Exists(Path.Long(p));
			return false;
		}

		public static string ReadAllText(string p)
		{
			return ReadAllText(p, Encoding.UTF8);
		}

		public static string ReadAllText(string p, Encoding e)
		{
			using (StreamReader r = new StreamReader(Open(p), e, true))
				return r.ReadToEnd();
		}

		public static byte[] ReadAllBytes(string p)
		{
			using (Stream s = Open(p))
				using (MemoryStream i = new MemoryStream())
				{
					s.CopyTo(i);
					return i.ToArray();
				}
		}

		public static DateTime GetLastWriteTime(string p)
		{
			return System.IO.File.GetLastWriteTime(Path.Long(p));
		}

		public static DateTime GetCreationTime(string p)
		{
			return System.IO.File.GetCreationTime(Path.Long(p));
		}

		public static void WriteAllText(string p, string t)
		{
			System.IO.File.WriteAllText(p, t);
		}

		public static Stream Create(string p)
		{
			return System.IO.File.Create(p);
		}
	}
	public class FileStream : System.IO.FileStream
	{
		public FileStream(string p, FileMode m, FileAccess a, FileShare s)
			: base(Path.Long(p), m, a, s)
		{
		}
	}
	public class Regex : System.Text.RegularExpressions.Regex
	{
		private static readonly MatchCollection None = new System.Text.RegularExpressions.Regex("(?!)").Matches("");

		private readonly string[][] words;

		private readonly List<string[]>[] byStart;

		public Regex(string p)
			: this(p, RegexOptions.None)
		{
		}

		public Regex(string p, RegexOptions o)
			: base(p, o)
		{
			if ((o & RegexOptions.IgnoreCase) == 0 || !p.StartsWith("(?:", StringComparison.Ordinal) || !p.EndsWith(")(?![a-z])", StringComparison.Ordinal))
				return;
			words = p.Substring(3, p.Length - 3 - ")(?![a-z])".Length).Split('|').Select((string w) => w.Split(new string[1] { "[ _-]?" }, StringSplitOptions.None))
				.ToArray();
			if (words.Any((string[] w) => w[0].Length < 2 || w.Any((string x) => x.Any((char c) => c < 'a' || c > 'z'))))
			{
				words = null;
				return;
			}
			byStart = new List<string[]>[1024];
			string[][] array = words;
			foreach (string[] w2 in array)
			{
				int i = Key(w2[0][0], w2[0][1]);
				(byStart[i] ?? (byStart[i] = new List<string[]>())).Add(w2);
			}
		}

		private static int Key(char a, char b)
		{
			return ((a & 0x1F) << 5) | (b & 0x1F);
		}

		public new MatchCollection Matches(string s)
		{
			if (words != null && !HasWord(s))
				return None;
			return base.Matches(s);
		}

		private bool HasWord(string s)
		{
			for (int i = 0; i + 1 < s.Length; i++)
			{
				List<string[]> j = byStart[Key(s[i], s[i + 1])];
				if (j == null)
					continue;
				foreach (string[] w in j)
				{
					if (At(s, i, w))
						return true;
				}
			}
			return false;
		}

		private static bool At(string s, int i, string[] parts)
		{
			for (int k = 0; k < parts.Length; k++)
			{
				if (k > 0 && i < s.Length && (s[i] == ' ' || s[i] == '_' || s[i] == '-'))
					i++;
				string p = parts[k];
				if (i + p.Length > s.Length)
					return false;
				for (int j = 0; j < p.Length; j++)
				{
					if ((s[i + j] | 0x20) != p[j])
						return false;
				}
				i += p.Length;
			}
			return true;
		}
	}
	public static class ZipFile
	{
		public static ZipArchive OpenRead(string p)
		{
			FileStream f = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.Read);
			try
			{
				return new ZipArchive(f, ZipArchiveMode.Read);
			}
			catch
			{
				f.Dispose();
				throw;
			}
		}
	}
	public sealed class FileInfo
	{
		private readonly System.IO.FileInfo f;

		public string FullName
		{
			get
			{
				return Path.Short(f.FullName);
			}
		}

		public string Name
		{
			get
			{
				return f.Name;
			}
		}

		public string Extension
		{
			get
			{
				return Path.GetExtension(f.Name);
			}
		}

		public bool Exists
		{
			get
			{
				return f.Exists;
			}
		}

		public long Length
		{
			get
			{
				return f.Length;
			}
		}

		public DateTime LastWriteTime
		{
			get
			{
				return f.LastWriteTime;
			}
		}

		public DateTime LastWriteTimeUtc
		{
			get
			{
				return f.LastWriteTimeUtc;
			}
		}

		public FileInfo(string p)
		{
			f = new System.IO.FileInfo(Path.Long(p));
		}

		internal FileInfo(System.IO.FileInfo i)
		{
			f = i;
		}
	}
	public sealed class DirectoryInfo
	{
		private readonly string p;

		public DirectoryInfo(string path)
		{
			p = path;
		}

		public IEnumerable<FileInfo> EnumerateFiles(string pattern, System.IO.EnumerationOptions o)
		{
			return Directory.Walk(p, pattern, o, 0).OfType<System.IO.FileInfo>().Select((System.IO.FileInfo i) => new FileInfo(i));
		}
	}
	public static class Directory
	{
		internal static IEnumerable<FileSystemInfo> Walk(string dir, string pattern, System.IO.EnumerationOptions o, int depth)
		{
			List<string> subs = new List<string>();
			IEnumerator<FileSystemInfo> e;
			try
			{
				e = new System.IO.DirectoryInfo(Path.Long(dir)).EnumerateFileSystemInfos().GetEnumerator();
			}
			catch (Exception x2)
			{
				if (depth <= 0 || !o.IgnoreInaccessible || (!(x2 is UnauthorizedAccessException) && !(x2 is IOException)))
					throw;
				yield break;
			}
			using (e)
			{
				while (true)
				{
					try
					{
						if (!e.MoveNext())
							break;
					}
					catch (Exception x)
					{
						if (depth > 0 && o.IgnoreInaccessible && (x is UnauthorizedAccessException || x is IOException))
							break;
						throw;
					}
					FileSystemInfo i = e.Current;
					if ((i.Attributes & o.AttributesToSkip) == 0)
					{
						if (o.RecurseSubdirectories && depth < o.MaxRecursionDepth && (i.Attributes & FileAttributes.Directory) != 0)
							subs.Add(Path.Short(i.FullName));
						if (pattern == "*" || pattern == "*.*" || i.Name.EndsWith(pattern.Substring(1), StringComparison.OrdinalIgnoreCase))
							yield return i;
					}
				}
			}
			foreach (string s in subs)
			{
				foreach (FileSystemInfo item in Walk(s, pattern, o, depth + 1))
				{
					yield return item;
				}
			}
		}

		public static bool Exists(string p)
		{
			if (p != null)
				return System.IO.Directory.Exists(Path.Long(p));
			return false;
		}

		public static DateTime GetLastWriteTime(string p)
		{
			return System.IO.Directory.GetLastWriteTime(Path.Long(p));
		}

		public static System.IO.DirectoryInfo GetParent(string p)
		{
			return System.IO.Directory.GetParent(p);
		}

		public static IEnumerable<string> EnumerateDirectories(string p)
		{
			return System.IO.Directory.EnumerateDirectories(Path.Long(p)).Select(Path.Short);
		}

		public static IEnumerable<string> EnumerateDirectories(string p, string pattern, System.IO.EnumerationOptions o)
		{
			return Walk(p, pattern, o, 0).OfType<System.IO.DirectoryInfo>().Select((System.IO.DirectoryInfo i) => Path.Short(i.FullName));
		}

		public static IEnumerable<string> EnumerateFiles(string p)
		{
			return EnumerateFiles(p, "*", SearchOption.TopDirectoryOnly);
		}

		public static IEnumerable<string> EnumerateFiles(string p, string pattern)
		{
			return EnumerateFiles(p, pattern, SearchOption.TopDirectoryOnly);
		}

		public static IEnumerable<string> EnumerateFiles(string p, string pattern, SearchOption s)
		{
			return System.IO.Directory.EnumerateFiles(Path.Long(p), pattern, s).Select(Path.Short);
		}

		public static IEnumerable<string> EnumerateFiles(string p, string pattern, System.IO.EnumerationOptions o)
		{
			return Walk(p, pattern, o, 0).OfType<System.IO.FileInfo>().Select((System.IO.FileInfo i) => Path.Short(i.FullName));
		}
	}
	public static class AppContext
	{
		public static string BaseDirectory = ".";
	}
	public static class Compat
	{
		private static readonly MethodInfo Clone = typeof(object).GetMethod("MemberwiseClone", BindingFlags.Instance | BindingFlags.NonPublic);

		public static T Copy<T>(T record)
		{
			return (T)Clone.Invoke(record, null);
		}

		public static bool Contains(this string s, string v, StringComparison c)
		{
			return s.IndexOf(v, c) >= 0;
		}

		public static bool Contains(this string s, char c)
		{
			return s.IndexOf(c) >= 0;
		}

		public static bool StartsWith(this string s, char c)
		{
			if (s.Length > 0)
				return s[0] == c;
			return false;
		}

		public static string[] Split(this string s, char c, StringSplitOptions o)
		{
			IEnumerable<string> r = s.Split(c).AsEnumerable();
			if ((o & (StringSplitOptions)2) != 0)
				r = r.Select((string x) => x.Trim());
			if ((o & StringSplitOptions.RemoveEmptyEntries) != 0)
				r = r.Where((string x) => x.Length > 0);
			return r.ToArray();
		}

		public static bool TryAdd<K, V>(this Dictionary<K, V> d, K k, V v)
		{
			if (d.ContainsKey(k))
				return false;
			d.Add(k, v);
			return true;
		}

		public static bool Remove<K, V>(this Dictionary<K, V> d, K k, out V v)
		{
			if (d.TryGetValue(k, out v))
				return d.Remove(k);
			return false;
		}

		public static V GetValueOrDefault<K, V>(this Dictionary<K, V> d, K k)
		{
			V v;
			d.TryGetValue(k, out v);
			return v;
		}

		public static V GetValueOrDefault<K, V>(this Dictionary<K, V> d, K k, V other)
		{
			V v;
			if (!d.TryGetValue(k, out v))
				return other;
			return v;
		}

		public static void Deconstruct<K, V>(this KeyValuePair<K, V> p, out K k, out V v)
		{
			k = p.Key;
			v = p.Value;
		}

		public static T MaxBy<T, K>(this IEnumerable<T> s, Func<T, K> f)
		{
			return s.Aggregate((T a, T b) => (Comparer<K>.Default.Compare(f(b), f(a)) <= 0) ? a : b);
		}

		public static IEnumerable<T[]> Chunk<T>(this IEnumerable<T> s, int n)
		{
			return s.Select((T x, int i) => new { x, i }).GroupBy(p => p.i / n, p => p.x).Select((IGrouping<int, T> g) => g.ToArray());
		}

		public static IEnumerable<R> Select<R>(this MatchCollection m, Func<Match, R> f)
		{
			return m.Cast<Match>().Select(f);
		}

		public static int Read(this Stream s, byte[] b)
		{
			return s.Read(b, 0, b.Length);
		}

		public static void Write(this Stream s, byte[] b)
		{
			s.Write(b, 0, b.Length);
		}

		public static HttpResponseMessage Send(this HttpClient h, HttpRequestMessage r)
		{
			return h.SendAsync(r).GetAwaiter().GetResult();
		}

		public static Stream ReadAsStream(this HttpContent c)
		{
			return c.ReadAsStreamAsync().GetAwaiter().GetResult();
		}

		public static Task<string> ReadAsStringAsync(this HttpContent c, CancellationToken t)
		{
			return c.ReadAsStringAsync();
		}

		public static Span<T> AsSpan<T>(this T[] a, int o, int n)
		{
			return new Span<T>(a, o, n);
		}

		[DllImport("msvcrt.dll", CallingConvention = CallingConvention.Cdecl)]
		private unsafe static extern byte* memchr(byte* p, int c, UIntPtr n);

		public unsafe static int IndexOf(this Span<byte> s, byte[] p)
		{
			int j = s.N - p.Length;
			if (j < 0)
				return -1;
			fixed (byte* a = &s.A[s.O])
			{
				fixed (byte* w = p)
				{
					byte* c = a;
					byte* last = a + j;
					while (c <= last && (c = memchr(c, *w, (UIntPtr)(ulong)(last - c + 1))) != null)
					{
						int i;
						for (i = 1; i < p.Length && c[i] == w[i]; i++)
						{
						}
						if (i == p.Length)
							return (int)(c - a);
						c++;
					}
					return -1;
				}
			}
		}
	}
	public static class StaticCompat
	{
		public static string ToHexString(byte[] b)
		{
			return BitConverter.ToString(b).Replace("-", "");
		}

		public static byte[] HashData(Stream s)
		{
			using (SHA256 h = SHA256.Create())
				return h.ComputeHash(s);
		}

		public static byte[] HashData(byte[] b)
		{
			using (SHA1 h = SHA1.Create())
				return h.ComputeHash(b);
		}

		public static int ToInt32(ReadOnlySpan<byte> s)
		{
			return BitConverter.ToInt32(s.A, s.O);
		}

		public static Encoding get_Latin1()
		{
			return Encoding.GetEncoding(28591);
		}

		public static StringSplitOptions get_TrimEntries()
		{
			return (StringSplitOptions)2;
		}

		public static bool IsAsciiLetter(char c)
		{
			if ((c | 0x20) >= 97)
				return (c | 0x20) <= 122;
			return false;
		}

		public static string Create<T>(int n, T state, SpanAction<char, T> f)
		{
			char[] a = new char[n];
			f(new Span<char>(a, 0, n), state);
			return new string(a);
		}

		public static string Join(char c, IEnumerable<string> v)
		{
			return string.Join(c.ToString(), v);
		}

		public static int get_ProcessId()
		{
			return Process.GetCurrentProcess().Id;
		}

		public static string get_ProcessPath()
		{
			return Process.GetCurrentProcess().MainModule.FileName;
		}
	}
	public delegate void SpanAction<T, A>(Span<T> span, A arg);
}
namespace SsTool.App
{
	public class App : Application
	{
		public App()
		{
			base.DispatcherUnhandledException += delegate(object _, DispatcherUnhandledExceptionEventArgs e)
			{
				Show(e.Exception);
				e.Handled = true;
			};
			AppDomain.CurrentDomain.UnhandledException += delegate(object _, UnhandledExceptionEventArgs e)
			{
				Show(e.ExceptionObject as Exception);
			};
			TaskScheduler.UnobservedTaskException += delegate(object _, UnobservedTaskExceptionEventArgs e)
			{
				Show(e.Exception);
				e.SetObserved();
			};
		}

		private static void Show(Exception ex)
		{
			MessageBox.Show(((ex != null) ? ex.ToString() : null) ?? "erreur inconnue", "Elysia SS : erreur (Ctrl+C pour copier)", MessageBoxButton.OK, MessageBoxImage.Hand);
		}
	}
	public sealed class FindingRow
	{
		private static readonly Brush High = B("#FF5C57");

		private static readonly Brush Medium = B("#FFA23A");

		private static readonly Brush Low = B("#C8B87A");

		private static readonly Brush Info = B("#6C7380");

		public Finding F { get; set/*init*/; }

		public DateTimeOffset Seen { get; set/*init*/; }

		public string Time
		{
			get
			{
				DateTimeOffset? time = F.Time;
				return (time.HasValue ? time.GetValueOrDefault().ToString("yyyy-MM-dd HH:mm") : null) ?? "";
			}
		}

		public string SeenText
		{
			get
			{
				return Seen.ToString("HH:mm:ss");
			}
		}

		public string Sev
		{
			get
			{
				return F.Severity.Label();
			}
		}

		public Brush SevBrush
		{
			get
			{
				switch (F.Severity)
				{
				case Severity.High:
					return High;
				case Severity.Medium:
					return Medium;
				case Severity.Low:
					return Low;
				default:
					return Info;
				}
			}
		}

		public string Module
		{
			get
			{
				return F.Module;
			}
		}

		public string Title
		{
			get
			{
				return F.Title;
			}
		}

		public string Evidence
		{
			get
			{
				return F.Evidence;
			}
		}

		public FindingRow(Finding F, DateTimeOffset Seen)
		{
			this.F = F;
			this.Seen = Seen;
		}

		private static Brush B(string hex)
		{
			SolidColorBrush obj = (SolidColorBrush)new BrushConverter().ConvertFromString(hex);
			obj.Freeze();
			return obj;
		}

		private FindingRow(FindingRow original)
		{
			F = original.F;
			Seen = original.Seen;
		}

	}
	public class MainWindow : Window
	{
		private readonly Signatures sigs = Signatures.LoadEmbedded();

		private readonly ObservableCollection<FindingRow> rows = new ObservableCollection<FindingRow>();

		private readonly ObservableCollection<FindingRow> history = new ObservableCollection<FindingRow>();

		private readonly ObservableCollection<FindingRow> live = new ObservableCollection<FindingRow>();

		private readonly ICollectionView view;

		private ScanResult result;

		private LiveMonitor monitor;

		private readonly string screenshotPath;

		private readonly bool autoSend;

		private RadioButton NavResults;

		private RadioButton NavInstances;

		private RadioButton NavLive;

		private RadioButton NavHistory;

		private RadioButton NavLog;

		private RadioButton NavSend;

		private TextBlock AdminText;

		private Button AdminBtn;

		private TextBlock ScoreText;

		private TextBlock VerdictText;

		private TextBlock SummaryText;

		private TextBlock ElysiaText;

		private Button CopyBtn;

		private Button ExportBtn;

		private Button ScanBtn;

		private ProgressBar Busy;

		private TextBlock StatusText;

		private Grid PanelResults;

		private ToggleButton ChipHigh;

		private ToggleButton ChipMed;

		private ToggleButton ChipLow;

		private ToggleButton ChipInfo;

		private TextBox SearchBox;

		private DataGrid ResultsGrid;

		private TextBox DetailBox;

		private Button Auto1;

		private Grid PanelInstances;

		private DataGrid InstancesGrid;

		private Grid PanelLive;

		private Button LiveBtn;

		private TextBlock LiveStatus;

		private DataGrid LiveGrid;

		private Grid PanelHistory;

		private DataGrid HistoryGrid;

		private Grid PanelLog;

		private Button Auto2;

		private TextBox LogBox;

		private ScrollViewer PanelSend;

		private StackPanel WebhookPanel;

		private PasswordBox WebhookBox;

		private TextBlock WebhookFixed;

		private TextBox NoteBox;

		private TextBox PreviewBox;

		private CheckBox SendConsent;

		private Button SendBtn;

		private TextBlock SendStatus;

		private Grid Consent;

		private CheckBox ConsentCheck;

		private Button ConsentBtn;

		public MainWindow()
		{
			InitializeComponent();
			view = CollectionViewSource.GetDefaultView(rows);
			view.Filter = delegate(object o)
			{
				FindingRow findingRow = o as FindingRow;
				return (object)findingRow != null && Visible(findingRow);
			};
			ResultsGrid.ItemsSource = view;
			LiveGrid.ItemsSource = live;
			HistoryGrid.ItemsSource = history;
			bool admin = Forensics.IsAdmin();
			AdminText.Text = (admin ? "Mode administrateur : analyse compl\u00e8te." : "Sans droits administrateur : Prefetch, journal USN et BAM seront ignor\u00e9s.");
			AdminBtn.Visibility = (admin ? Visibility.Collapsed : Visibility.Visible);
			string file = Path.Combine(AppContext.BaseDirectory, "webhook.txt");
			string url = (File.Exists(file) ? File.ReadAllText(file).Trim() : EmbeddedWebhook());
			if (DiscordWebhook.IsValidUrl(url))
			{
				WebhookBox.Password = url;
				WebhookPanel.Visibility = Visibility.Collapsed;
				WebhookFixed.Visibility = Visibility.Visible;
				autoSend = true;
			}
			string[] args = Environment.GetCommandLineArgs();
			int i = Array.IndexOf(args, "--screenshot");
			if (i >= 0 && i + 1 < args.Length)
			{
				screenshotPath = args[i + 1];
				base.Loaded += async delegate
				{
					await ScreenshotMode();
				};
			}
		}

		private static string EmbeddedWebhook()
		{
			using (Stream s = typeof(MainWindow).Assembly.GetManifestResourceStream("webhook.txt"))
			{
				if (s == null)
					return null;
				using (StreamReader r = new StreamReader(s))
					return r.ReadToEnd().Trim();
			}
		}

		private bool Visible(FindingRow r)
		{
			bool valueOrDefault;
			switch (r.F.Severity)
			{
			case Severity.High:
				valueOrDefault = ChipHigh.IsChecked.GetValueOrDefault();
				break;
			case Severity.Medium:
				valueOrDefault = ChipMed.IsChecked.GetValueOrDefault();
				break;
			case Severity.Low:
				valueOrDefault = ChipLow.IsChecked.GetValueOrDefault();
				break;
			default:
				valueOrDefault = ChipInfo.IsChecked.GetValueOrDefault();
				break;
			}
			bool num = valueOrDefault;
			string q = SearchBox.Text.Trim();
			if (num)
			{
				if (q.Length != 0 && !r.Title.Contains(q, StringComparison.OrdinalIgnoreCase) && !r.Evidence.Contains(q, StringComparison.OrdinalIgnoreCase))
					return r.Module.Contains(q, StringComparison.OrdinalIgnoreCase);
				return true;
			}
			return false;
		}

		private void Nav_Checked(object s, RoutedEventArgs e)
		{
			if (PanelResults != null)
			{
				PanelResults.Visibility = ((!NavResults.IsChecked.GetValueOrDefault()) ? Visibility.Collapsed : Visibility.Visible);
				PanelInstances.Visibility = ((!NavInstances.IsChecked.GetValueOrDefault()) ? Visibility.Collapsed : Visibility.Visible);
				PanelLive.Visibility = ((!NavLive.IsChecked.GetValueOrDefault()) ? Visibility.Collapsed : Visibility.Visible);
				PanelHistory.Visibility = ((!NavHistory.IsChecked.GetValueOrDefault()) ? Visibility.Collapsed : Visibility.Visible);
				PanelLog.Visibility = ((!NavLog.IsChecked.GetValueOrDefault()) ? Visibility.Collapsed : Visibility.Visible);
				PanelSend.Visibility = ((!NavSend.IsChecked.GetValueOrDefault()) ? Visibility.Collapsed : Visibility.Visible);
				if (NavSend.IsChecked.GetValueOrDefault())
					RefreshPreview();
			}
		}

		private void ConsentCheck_Click(object s, RoutedEventArgs e)
		{
			ConsentBtn.IsEnabled = ConsentCheck.IsChecked.GetValueOrDefault();
		}

		private void Consent_Click(object s, RoutedEventArgs e)
		{
			Consent.Visibility = Visibility.Collapsed;
		}

		private void Admin_Click(object s, RoutedEventArgs e)
		{
			try
			{
				Process.Start(new ProcessStartInfo(StaticCompat.get_ProcessPath())
				{
					UseShellExecute = true,
					Verb = "runas"
				});
				Application.Current.Shutdown();
			}
			catch
			{
				StatusText.Text = "\u00c9l\u00e9vation refus\u00e9e : le scan continue sans droits administrateur.";
			}
		}

		private async void Scan_Click(object s, RoutedEventArgs e)
		{
			await RunScan();
		}

		private async Task RunScan()
		{
			Button scanBtn = ScanBtn;
			Button copyBtn = CopyBtn;
			bool flag2 = (ExportBtn.IsEnabled = false);
			bool isEnabled = (copyBtn.IsEnabled = flag2);
			scanBtn.IsEnabled = isEnabled;
			Busy.Visibility = Visibility.Visible;
			VerdictText.Text = "Scan en cours\u2026";
			ScoreText.Text = "\u2026";
			try
			{
				Progress<string> progress = new Progress<string>(delegate(string m)
				{
					StatusText.Text = m;
				});
				result = await Task.Run(() => Scanner.Run(sigs, progress));
				rows.Clear();
				foreach (Finding f3 in result.Findings.OrderByDescending((Finding f) => f.Severity).ThenBy((Finding f) => f.Time))
				{
					rows.Add(new FindingRow(f3, result.At));
				}
				foreach (Finding f2 in result.Findings.Where((Finding f) => f.Severity > Severity.Info).OrderByDescending((Finding f) => f.Severity))
				{
					history.Insert(0, new FindingRow(f2, result.At));
				}
				InstancesGrid.ItemsSource = result.GameDirs;
				LogBox.Text = string.Join("\n", result.Log);
				ShowVerdict();
				StatusText.Text = string.Format("Scan termin\u00e9 \u00e0 {0:HH:mm:ss} : {1} instance(s), {2} constat(s).", result.At, result.GameDirs.Count, result.Findings.Count);
				Button copyBtn2 = CopyBtn;
				isEnabled = (ExportBtn.IsEnabled = true);
				copyBtn2.IsEnabled = isEnabled;
				if (autoSend && screenshotPath == null)
					await AutoSend();
			}
			catch (Exception ex)
			{
				VerdictText.Text = "Le scan a \u00e9chou\u00e9";
				StatusText.Text = ex.Message;
				ScoreText.Text = "!";
				LogBox.Text = ex.ToString();
				MessageBox.Show(ex.ToString(), "Elysia SS : le scan a \u00e9chou\u00e9 (Ctrl+C pour copier)", MessageBoxButton.OK, MessageBoxImage.Hand);
			}
			finally
			{
				ScanBtn.IsEnabled = true;
				Busy.Visibility = Visibility.Hidden;
			}
		}

		private void ShowVerdict()
		{
			Verdict v = Scoring.Score(result.Findings);
			ScoreText.Text = v.Score.ToString();
			ScoreText.Foreground = (Brush)FindResource((v.High > 0) ? "High" : ((v.Medium > 0) ? "Medium" : ((v.Low > 0) ? "Low" : "Accent")));
			VerdictText.Text = v.Label;
			SummaryText.Text = string.Format("{0} cheat(s) connu(s), {1} \u00e0 v\u00e9rifier, {2} faible(s). \u00ab \u00c0 v\u00e9rifier \u00bb ne veut pas dire triche : regarde la preuve et demande au joueur.", v.High, v.Medium, v.Low);
			List<Finding> conns = result.Findings.Where((Finding f) => f.Kind == "connection" && f.Time.HasValue).OrderBy((Finding f) => f.Time).ToList();
			TextBlock elysiaText = ElysiaText;
			object text;
			if (conns.Count != 0)
				text = string.Format("{0} connexion(s) \u00e0 elysiasmp dans les logs, la derni\u00e8re le {1:dd/MM/yyyy \u00e0 HH:mm}.", conns.Count, conns[conns.Count - 1].Time);
			else
				text = "Aucune connexion \u00e0 elysiasmp trouv\u00e9e dans les logs de ce PC.";
			elysiaText.Text = (string)text;
		}

		private void Filter_Changed(object s, RoutedEventArgs e)
		{
			ICollectionView collectionView = view;
			if (collectionView != null)
				collectionView.Refresh();
		}

		private void Results_SelectionChanged(object s, SelectionChangedEventArgs e)
		{
			TextBox detailBox = DetailBox;
			FindingRow r = ResultsGrid.SelectedItem as FindingRow;
			object text;
			if ((object)r == null)
				text = "";
			else
			{
				string[] obj = new string[6] { r.Module, " \u00b7 ", r.Sev, null, null, null };
				DateTimeOffset? time = r.F.Time;
				object obj2;
				if (time.HasValue)
				{
					DateTimeOffset t = time.GetValueOrDefault();
					obj2 = string.Format(" \u00b7 {0:yyyy-MM-dd HH:mm:ss}", t);
				}
				else
					obj2 = "";
				obj[3] = (string)obj2;
				obj[4] = "\n";
				obj[5] = r.Evidence;
				text = string.Concat(obj);
			}
			detailBox.Text = (string)text;
		}

		private void CopyLog_Click(object s, RoutedEventArgs e)
		{
			if (LogBox.Text.Length > 0)
				Clipboard.SetText(LogBox.Text);
		}

		private void CopyEvidence_Click(object s, RoutedEventArgs e)
		{
			if (DetailBox.Text.Length > 0)
				Clipboard.SetText(DetailBox.Text);
		}

		private ReportMeta Meta()
		{
			return new ReportMeta(result.At, result.Admin, result.GameDirs.Count, string.IsNullOrWhiteSpace(NoteBox.Text) ? null : NoteBox.Text.Trim());
		}

		private void Copy_Click(object s, RoutedEventArgs e)
		{
			Clipboard.SetText(ReportBuilder.Text(result.Findings, Meta()));
			StatusText.Text = "R\u00e9sultats copi\u00e9s dans le presse-papiers.";
		}

		private void Export_Click(object s, RoutedEventArgs e)
		{
			SaveFileDialog dlg = new SaveFileDialog
			{
				Filter = "Rapport HTML|*.html|JSON|*.json|Texte|*.txt",
				FileName = string.Format("rapport-ss-{0:yyyyMMdd-HHmm}", DateTime.Now)
			};
			if (dlg.ShowDialog().GetValueOrDefault())
			{
				ReportMeta i = Meta();
				string fileName = dlg.FileName;
				string text = Path.GetExtension(dlg.FileName).ToLowerInvariant();
				string t = ((text == ".json") ? ReportBuilder.Json(result.Findings, i) : ((!(text == ".txt")) ? ReportBuilder.Html(result.Findings, i) : ReportBuilder.Text(result.Findings, i)));
				File.WriteAllText(fileName, t);
				StatusText.Text = "Rapport \u00e9crit dans " + dlg.FileName;
			}
		}

		private void Live_Click(object s, RoutedEventArgs e)
		{
			if (monitor != null)
			{
				monitor.Dispose();
				monitor = null;
				LiveBtn.Content = "D\u00e9marrer la surveillance";
				LiveStatus.Text = "Arr\u00eat\u00e9e.";
				return;
			}
			if ((object)result == null)
			{
				LiveStatus.Text = "Lance d'abord un scan : la surveillance a besoin de la liste des instances.";
				return;
			}
			monitor = new LiveMonitor(sigs, result.GameDirs);
			monitor.Detected += delegate(Finding f)
			{
				base.Dispatcher.BeginInvoke((Action)delegate
				{
					FindingRow findingRow = new FindingRow(f, DateTimeOffset.Now);
					live.Insert(0, findingRow);
					if (f.Severity > Severity.Info)
						history.Insert(0, findingRow);
					LiveStatus.Text = "Active \u00b7 dernier \u00e9v\u00e9nement " + findingRow.SeenText;
				});
			};
			monitor.Start(Scanner.ExtraDirs(), Scanner.TempDirs());
			LiveBtn.Content = "Arr\u00eater la surveillance";
			LiveStatus.Text = "Active.";
		}

		protected override void OnClosed(EventArgs e)
		{
			LiveMonitor liveMonitor = monitor;
			if (liveMonitor != null)
				liveMonitor.Dispose();
			base.OnClosed(e);
		}

		private async Task AutoSend()
		{
			StatusText.Text = "Envoi automatique du rapport au staff\u2026";
			string err = await DiscordWebhook.SendAsync(WebhookBox.Password, result.Findings, Meta());
			StatusText.Text = ((err == null) ? "Scan termin\u00e9 : rapport envoy\u00e9 automatiquement au staff." : ("Scan termin\u00e9, mais l'envoi au staff a \u00e9chou\u00e9 : " + err));
		}

		private void Note_Changed(object s, TextChangedEventArgs e)
		{
			if (base.IsLoaded && NavSend.IsChecked.GetValueOrDefault())
				RefreshPreview();
		}

		private void RefreshPreview()
		{
			PreviewBox.Text = (((object)result == null) ? "Lance d'abord un scan." : string.Format("Rapport SS : {0}\n{1}\n{2}\n+ fichier joint : rapport-ss-{3:yyyyMMdd-HHmm}.html (rapport complet)", Scoring.Score(result.Findings).Label, string.IsNullOrWhiteSpace(NoteBox.Text) ? "" : ("Note : " + NoteBox.Text.Trim() + "\n"), DiscordWebhook.Summary(result.Findings), result.At));
			UpdateSendEnabled();
		}

		private void SendConsent_Click(object s, RoutedEventArgs e)
		{
			UpdateSendEnabled();
		}

		private void UpdateSendEnabled()
		{
			SendBtn.IsEnabled = (object)result != null && SendConsent.IsChecked.GetValueOrDefault();
		}

		private async void Send_Click(object s, RoutedEventArgs e)
		{
			SendBtn.IsEnabled = false;
			SendStatus.Foreground = (Brush)FindResource("Muted");
			SendStatus.Text = "Envoi\u2026";
			string err = await DiscordWebhook.SendAsync(WebhookBox.Password, result.Findings, Meta());
			SendStatus.Foreground = (Brush)FindResource((err == null) ? "Accent" : "High");
			SendStatus.Text = err ?? "Rapport envoy\u00e9.";
			UpdateSendEnabled();
		}

		private async Task ScreenshotMode()
		{
			string[] args = Environment.GetCommandLineArgs();
			if (!args.Contains("--consent"))
			{
				Consent.Visibility = Visibility.Collapsed;
				await RunScan();
				(args.Contains("--send") ? NavSend : NavResults).IsChecked = true;
			}
			await Task.Delay(400);
			UpdateLayout();
			RenderTargetBitmap rtb = new RenderTargetBitmap((int)base.ActualWidth, (int)base.ActualHeight, 96.0, 96.0, PixelFormats.Pbgra32);
			rtb.Render(this);
			PngBitmapEncoder enc = new PngBitmapEncoder();
			enc.Frames.Add(BitmapFrame.Create(rtb));
			using (Stream fs = File.Create(screenshotPath))
				enc.Save(fs);
			Application.Current.Shutdown();
		}

		private void InitializeComponent()
		{
			Window w;
			using (Stream s = typeof(MainWindow).Assembly.GetManifestResourceStream("ui.xaml"))
				w = (Window)XamlReader.Load(s);
			base.Resources = w.Resources;
			LocalValueEnumerator props = w.GetLocalValueEnumerator();
			object content = w.Content;
			w.Content = null;
			while (props.MoveNext())
			{
				if (!props.Current.Property.ReadOnly && props.Current.Property != ContentControl.ContentProperty && props.Current.Property != NameScope.NameScopeProperty)
					SetValue(props.Current.Property, props.Current.Value);
			}
			base.WindowStartupLocation = w.WindowStartupLocation;
			base.Content = content;
			Wire(NameScope.GetNameScope(w));
		}

		private void Wire(INameScope n)
		{
			NavResults = (RadioButton)n.FindName("NavResults");
			NavInstances = (RadioButton)n.FindName("NavInstances");
			NavLive = (RadioButton)n.FindName("NavLive");
			NavHistory = (RadioButton)n.FindName("NavHistory");
			NavLog = (RadioButton)n.FindName("NavLog");
			NavSend = (RadioButton)n.FindName("NavSend");
			AdminText = (TextBlock)n.FindName("AdminText");
			AdminBtn = (Button)n.FindName("AdminBtn");
			ScoreText = (TextBlock)n.FindName("ScoreText");
			VerdictText = (TextBlock)n.FindName("VerdictText");
			SummaryText = (TextBlock)n.FindName("SummaryText");
			ElysiaText = (TextBlock)n.FindName("ElysiaText");
			CopyBtn = (Button)n.FindName("CopyBtn");
			ExportBtn = (Button)n.FindName("ExportBtn");
			ScanBtn = (Button)n.FindName("ScanBtn");
			Busy = (ProgressBar)n.FindName("Busy");
			StatusText = (TextBlock)n.FindName("StatusText");
			PanelResults = (Grid)n.FindName("PanelResults");
			ChipHigh = (ToggleButton)n.FindName("ChipHigh");
			ChipMed = (ToggleButton)n.FindName("ChipMed");
			ChipLow = (ToggleButton)n.FindName("ChipLow");
			ChipInfo = (ToggleButton)n.FindName("ChipInfo");
			SearchBox = (TextBox)n.FindName("SearchBox");
			ResultsGrid = (DataGrid)n.FindName("ResultsGrid");
			DetailBox = (TextBox)n.FindName("DetailBox");
			Auto1 = (Button)n.FindName("Auto1");
			PanelInstances = (Grid)n.FindName("PanelInstances");
			InstancesGrid = (DataGrid)n.FindName("InstancesGrid");
			PanelLive = (Grid)n.FindName("PanelLive");
			LiveBtn = (Button)n.FindName("LiveBtn");
			LiveStatus = (TextBlock)n.FindName("LiveStatus");
			LiveGrid = (DataGrid)n.FindName("LiveGrid");
			PanelHistory = (Grid)n.FindName("PanelHistory");
			HistoryGrid = (DataGrid)n.FindName("HistoryGrid");
			PanelLog = (Grid)n.FindName("PanelLog");
			Auto2 = (Button)n.FindName("Auto2");
			LogBox = (TextBox)n.FindName("LogBox");
			PanelSend = (ScrollViewer)n.FindName("PanelSend");
			WebhookPanel = (StackPanel)n.FindName("WebhookPanel");
			WebhookBox = (PasswordBox)n.FindName("WebhookBox");
			WebhookFixed = (TextBlock)n.FindName("WebhookFixed");
			NoteBox = (TextBox)n.FindName("NoteBox");
			PreviewBox = (TextBox)n.FindName("PreviewBox");
			SendConsent = (CheckBox)n.FindName("SendConsent");
			SendBtn = (Button)n.FindName("SendBtn");
			SendStatus = (TextBlock)n.FindName("SendStatus");
			Consent = (Grid)n.FindName("Consent");
			ConsentCheck = (CheckBox)n.FindName("ConsentCheck");
			ConsentBtn = (Button)n.FindName("ConsentBtn");
			NavResults.Checked += Nav_Checked;
			NavInstances.Checked += Nav_Checked;
			NavLive.Checked += Nav_Checked;
			NavHistory.Checked += Nav_Checked;
			NavLog.Checked += Nav_Checked;
			NavSend.Checked += Nav_Checked;
			AdminBtn.Click += Admin_Click;
			CopyBtn.Click += Copy_Click;
			ExportBtn.Click += Export_Click;
			ScanBtn.Click += Scan_Click;
			ChipHigh.Click += Filter_Changed;
			ChipMed.Click += Filter_Changed;
			ChipLow.Click += Filter_Changed;
			ChipInfo.Click += Filter_Changed;
			SearchBox.TextChanged += Filter_Changed;
			ResultsGrid.SelectionChanged += Results_SelectionChanged;
			Auto1.Click += CopyEvidence_Click;
			LiveBtn.Click += Live_Click;
			Auto2.Click += CopyLog_Click;
			NoteBox.TextChanged += Note_Changed;
			SendConsent.Click += SendConsent_Click;
			SendBtn.Click += Send_Click;
			ConsentCheck.Click += ConsentCheck_Click;
			ConsentBtn.Click += Consent_Click;
		}
	}
	internal static class Process
	{
		public static string Arguments = "";

		public static void Start(ProcessStartInfo i)
		{
			i.Arguments = Arguments;
			System.Diagnostics.Process.Start(i);
		}
	}
	public static class Launcher
	{
		public static void Run(string folder, string restartArguments)
		{
			AppContext.BaseDirectory = folder;
			Process.Arguments = restartArguments;
			ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
			new App().Run(new MainWindow());
		}
	}
}
namespace SsTool.Core
{
	public static class Authenticode
	{
		private static readonly ConcurrentDictionary<string, string> Cache = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);

		public static string Signer(string path)
		{
			return Cache.GetOrAdd(path, (string p) =>
			{
				try
				{
					return new X509Certificate2(X509Certificate.CreateFromSignedFile(p)).GetNameInfo(X509NameType.SimpleName, false);
				}
				catch
				{
					return (string)null;
				}
			});
		}
	}
	public static class KnownCheats
	{
		[TupleElementNames(new string[] { "Name", "Source" })]
		private static readonly Lazy<Dictionary<string, ValueTuple<string, bool>>> Table = new Lazy<Dictionary<string, ValueTuple<string, bool>>>(() =>
		{
			Assembly executingAssembly = Assembly.GetExecutingAssembly();
			using (StreamReader streamReader = new StreamReader(executingAssembly.GetManifestResourceStream(executingAssembly.GetManifestResourceNames().Single((string n) => n.EndsWith("cheat-hashes.txt")))))
				return streamReader.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries | StaticCompat.get_TrimEntries()).Select((string l) => l.Split(';'))
					.Where((string[] p) => p.Length == 3)
					.ToDictionary((string[] p) => p[0], (string[] p) => new ValueTuple<string, bool>(p[1], p[2] == "S"));
		});

		private static readonly string[] Domains = new string[15]
		{
			"meteorclient.com", "wurstclient.net", "liquidbounce.net", "ccbluex.net", "vape.gg", "doomsdayclient.com", "rusherhack.org", "futureclient.net", "intent.store", "riseclient.com",
			"impactclient.net", "sigmaclient.info", "boze.dev", "aristois.net", "prestigeclient.vip"
		};

		public static int Count
		{
			get
			{
				return Table.Value.Count;
			}
		}

		[return: TupleElementNames(new string[] { "Name", "Source" })]
		public static ValueTuple<string, bool>? Find(string sha256)
		{
			ValueTuple<string, bool> v;
			if (sha256 == null || sha256.Length < 16 || !Table.Value.TryGetValue(sha256.Substring(0, 16).ToLowerInvariant(), out v))
				return null;
			return v;
		}

		public static string Domain(string host)
		{
			host = host.TrimEnd('.').ToLowerInvariant();
			return Domains.FirstOrDefault((string d) => host == d || host.EndsWith("." + d));
		}
	}
	public static class JarInspector
	{
		public sealed class Facts
		{
			public int Classes;

			public int ShortNames;

			public int OddNames;

			public int Structure;

			public int DoomsdayBlobs;

			public long Opaque;

			public bool Defines;

			public bool Agent;

			public bool Plugin;

			public bool Mod;

			public bool Loader;

			public bool ImGui;

			public bool Truncated;

			public bool Encrypted;

			public readonly SortedSet<string> ClassModules = new SortedSet<string>(StringComparer.Ordinal);

			public readonly SortedSet<string> TextModules = new SortedSet<string>(StringComparer.Ordinal);

			public readonly SortedSet<string> LoaderClasses = new SortedSet<string>(StringComparer.Ordinal);

			public string Known
			{
				get
				{
					if (!Agent || DoomsdayBlobs < 3)
						return null;
					return "Doomsday";
				}
			}
		}

		private const long MaxInflated = 83886080L;

		private const string Names = "kill[ _-]?aura|trigger[ _-]?bot|aim[ _-]?assist|aim[ _-]?bot|auto[ _-]?clicker|crystal[ _-]?aura|auto[ _-]?crystal|anchor[ _-]?aura|auto[ _-]?anchor|auto[ _-]?hit[ _-]?crystal|auto[ _-]?double[ _-]?hand|hover[ _-]?totem|auto[ _-]?inventory[ _-]?totem|auto[ _-]?totem|legit[ _-]?totem|shield[ _-]?disabler|auto[ _-]?mace|elytra[ _-]?fly|anti[ _-]?knockback|bed[ _-]?aura|surround[ _-]?break|self[ _-]?destruct|chest[ _-]?stealer|no[ _-]?fall|nuker|scaffold|auto[ _-]?pot|auto[ _-]?web|player[ _-]?esp|storage[ _-]?esp|chest[ _-]?esp|hole[ _-]?esp";

		private static readonly Regex Text = new Regex("(?:kill[ _-]?aura|trigger[ _-]?bot|aim[ _-]?assist|aim[ _-]?bot|auto[ _-]?clicker|crystal[ _-]?aura|auto[ _-]?crystal|anchor[ _-]?aura|auto[ _-]?anchor|auto[ _-]?hit[ _-]?crystal|auto[ _-]?double[ _-]?hand|hover[ _-]?totem|auto[ _-]?inventory[ _-]?totem|auto[ _-]?totem|legit[ _-]?totem|shield[ _-]?disabler|auto[ _-]?mace|elytra[ _-]?fly|anti[ _-]?knockback|bed[ _-]?aura|surround[ _-]?break|self[ _-]?destruct|chest[ _-]?stealer|no[ _-]?fall|nuker|scaffold|auto[ _-]?pot|auto[ _-]?web|player[ _-]?esp|storage[ _-]?esp|chest[ _-]?esp|hole[ _-]?esp)(?![a-z])", RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

		private static readonly Regex ClassName = new Regex("^(?:kill[ _-]?aura|trigger[ _-]?bot|aim[ _-]?assist|aim[ _-]?bot|auto[ _-]?clicker|crystal[ _-]?aura|auto[ _-]?crystal|anchor[ _-]?aura|auto[ _-]?anchor|auto[ _-]?hit[ _-]?crystal|auto[ _-]?double[ _-]?hand|hover[ _-]?totem|auto[ _-]?inventory[ _-]?totem|auto[ _-]?totem|legit[ _-]?totem|shield[ _-]?disabler|auto[ _-]?mace|elytra[ _-]?fly|anti[ _-]?knockback|bed[ _-]?aura|surround[ _-]?break|self[ _-]?destruct|chest[ _-]?stealer|no[ _-]?fall|nuker|scaffold|auto[ _-]?pot|auto[ _-]?web|player[ _-]?esp|storage[ _-]?esp|chest[ _-]?esp|hole[ _-]?esp|reach|velocity|flight|criticals|tracers|x-?ray)(?:module|hack|feature|mod)?$", RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

		private static readonly Regex Layout = new Regex("/(?:modules?|hacks?|features?|cheats?)/(?:impl/)?(?:combat|movement|ghost|crystal|exploit|blatant)/", RegexOptions.IgnoreCase | RegexOptions.Compiled);

		private static readonly Regex LoaderName = new Regex("^(PayloadLoader|PayloadUpdater|PayloadCache|PayloadDownloader|MemoryFs|MemoryFileSystem|MemoryClassLoader|InMemoryClassLoader|InMemoryJar\\w*|RemoteLoader|RemoteClassLoader|Stage2\\w*)$", RegexOptions.Compiled);

		private static string Norm(string s)
		{
			return s.ToLowerInvariant().Replace(" ", "").Replace("_", "")
				.Replace("-", "");
		}

		public static Facts Read(string file)
		{
			try
			{
				using (FileStream fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
					using (ZipArchive z = new ZipArchive(fs, ZipArchiveMode.Read))
					{
						Facts f = new Facts();
						long left = 83886080L;
						Walk(z, f, 0, ref left);
						return f;
					}
			}
			catch
			{
				return null;
			}
		}

		private static byte[] Bytes(ZipArchiveEntry e, ref long left)
		{
			if (left <= 0)
				return null;
			using (Stream s = e.Open())
				using (MemoryStream ms = new MemoryStream())
				{
					byte[] buf = new byte[81920];
					int i;
					while ((i = s.Read(buf)) > 0)
					{
						ms.Write(buf, 0, i);
						if ((left -= i) <= 0)
							return null;
					}
					return ms.ToArray();
				}
		}

		private static void Walk(ZipArchive z, Facts f, int depth, ref long left)
		{
			foreach (ZipArchiveEntry e in z.Entries)
			{
				string j = e.FullName.TrimEnd('/');
				try
				{
					if (j.EndsWith(".class", StringComparison.OrdinalIgnoreCase))
					{
						f.Classes++;
						string text = j;
						int num = j.LastIndexOf('/') + 1;
						string simple = text.Substring(num, text.Length - 6 - num).Split('$')[0];
						if (simple.Length <= 2 || simple.All((char c) => "Il1".Contains(c)) || simple.All((char c) => "Oo0".Contains(c)))
							f.ShortNames++;
						if (j.Any((char c) => c < ' ' || c > '~'))
							f.OddNames++;
						if (ClassName.IsMatch(simple))
							f.ClassModules.Add(System.Text.RegularExpressions.Regex.Replace(Norm(simple), "(module|hack|feature|mod)$", ""));
						if (LoaderName.IsMatch(simple))
							f.LoaderClasses.Add(simple);
						if (Layout.IsMatch("/" + j))
							f.Structure++;
						byte[] b = Bytes(e, ref left);
						if (b == null)
						{
							f.Truncated = true;
							continue;
						}
						string t = StaticCompat.get_Latin1().GetString(b);
						foreach (Match i in Text.Matches(t))
						{
							if (i.Index == 0 || !StaticCompat.IsAsciiLetter(t[i.Index - 1]))
								f.TextModules.Add(Norm(i.Value));
						}
						if (t.Contains("defineClass", StringComparison.Ordinal))
							f.Defines = true;
						if (t.Contains("defineClass", StringComparison.Ordinal) && (t.Contains("java/net/URL", StringComparison.Ordinal) || t.Contains("java/net/http/HttpClient", StringComparison.Ordinal)))
							f.Loader = true;
						continue;
					}
					if (j.EndsWith(".jar", StringComparison.OrdinalIgnoreCase))
					{
						if (j.Contains("imgui", StringComparison.OrdinalIgnoreCase))
							f.ImGui = true;
						if (depth >= 3)
							continue;
						byte[] b2 = Bytes(e, ref left);
						if (b2 == null)
						{
							f.Truncated = true;
							continue;
						}
						using (ZipArchive sub = new ZipArchive(new MemoryStream(b2), ZipArchiveMode.Read))
							Walk(sub, f, depth + 1, ref left);
						continue;
					}
					if (e.Length > 0 && !j.StartsWith("META-INF/") && !j.Substring(j.LastIndexOf('/') + 1).Contains('.'))
					{
						f.Opaque += e.Length;
						if (System.Text.RegularExpressions.Regex.IsMatch(j, "^net/java/[a-z]$"))
							f.DoomsdayBlobs++;
						continue;
					}
					bool flag = depth == 0;
					if (flag)
					{
						bool flag2;
						switch (j)
						{
						case "plugin.yml":
						case "paper-plugin.yml":
						case "bungee.yml":
						case "velocity-plugin.json":
							flag2 = true;
							break;
						default:
							flag2 = false;
							break;
						}
						flag = flag2;
					}
					if (flag)
					{
						f.Plugin = true;
						continue;
					}
					flag = depth == 0;
					if (flag)
					{
						bool flag2;
						switch (j)
						{
						case "fabric.mod.json":
						case "quilt.mod.json":
						case "META-INF/mods.toml":
						case "META-INF/neoforge.mods.toml":
						case "mcmod.info":
							flag2 = true;
							break;
						default:
							flag2 = false;
							break;
						}
						flag = flag2;
					}
					if (flag)
						f.Mod = true;
					else if (depth == 0 && j == "META-INF/MANIFEST.MF")
					{
						byte[] mf = Bytes(e, ref left);
						if (mf != null)
							f.Agent = System.Text.RegularExpressions.Regex.IsMatch(Encoding.UTF8.GetString(mf), "(?im)^(Premain-Class|Agent-Class|Launcher-Agent-Class):");
					}
				}
				catch (InvalidDataException)
				{
					f.Encrypted = true;
				}
			}
		}

		[return: TupleElementNames(new string[] { "Sev", "Why" })]
		public static ValueTuple<Severity, string>? Judge(Facts f)
		{
			if (f.Plugin && !f.Mod)
				return null;
			List<string> why = new List<string>();
			int points = 0;
			List<string> all = f.ClassModules.Union(f.TextModules).ToList();
			if (all.Count >= 6)
			{
				points += 4;
				why.Add(string.Format("{0} module names cheats use: {1}", all.Count, string.Join(", ", all.Take(12))));
			}
			else if (all.Count >= 3)
			{
				points += ((all.Count >= 5) ? 3 : 2);
				why.Add("module names cheats use: " + string.Join(", ", all));
			}
			if (f.Structure >= 5 && all.Count > 0)
			{
				points++;
				why.Add(string.Format("classes sorted like in a client ({0} classes under modules/combat, movement, ghost...)", f.Structure));
			}
			if (f.LoaderClasses.Count > 0)
			{
				points += 2;
				why.Add("hidden loader classes: " + string.Join(", ", f.LoaderClasses));
			}
			bool obf = f.Classes >= 20 && f.ShortNames * 10 >= f.Classes * 6;
			if (f.Loader && (obf || f.Classes < 40))
			{
				points += 2;
				why.Add("downloads code and loads it in memory: the real client may not be in this file");
			}
			if (f.Defines && f.Classes < 40 && f.Opaque > 100000)
			{
				points += 3;
				why.Add(string.Format("{0} KB of data without a file type next to only {1} classes that load code: the real program is probably encrypted inside", f.Opaque / 1024, f.Classes));
			}
			if (f.OddNames > 0 && f.OddNames * 5 >= f.Classes)
			{
				points++;
				why.Add(string.Format("{0} class names with invisible/odd characters", f.OddNames));
			}
			if (f.Encrypted && f.Classes > 0)
			{
				points++;
				why.Add("contains unreadable or protected entries");
			}
			if (f.Agent && !f.Mod && points > 0)
			{
				points++;
				why.Add("Java agent (made to be injected)");
			}
			if (obf)
			{
				points++;
				why.Add(string.Format("obfuscated ({0}% of class names)", 100 * f.ShortNames / f.Classes));
			}
			if (f.ImGui && points > 0)
			{
				points++;
				why.Add("bundles ImGui (overlay menu)");
			}
			if (points < 3 && f.LoaderClasses.Count <= 0)
			{
				if (points != 2 || all.Count <= 0)
				{
					if (points < 2)
					{
						if (!(points == 1 && obf))
							return null;
						return new ValueTuple<Severity, string>((!f.Mod) ? Severity.Low : Severity.Medium, string.Join("; ", why) + ": its code cannot be judged automatically, ask the player what it is and have it inspected");
					}
					return new ValueTuple<Severity, string>(Severity.Medium, string.Join("; ", why));
				}
				return new ValueTuple<Severity, string>(Severity.Low, string.Join("; ", why));
			}
			return new ValueTuple<Severity, string>(Severity.Medium, string.Join("; ", why));
		}
	}
	public static class Origin
	{
		public static List<string> Hosts(string file)
		{
			try
			{
				return Parse(File.ReadAllText(file + ":Zone.Identifier"));
			}
			catch
			{
				return new List<string>();
			}
		}

		public static List<string> Parse(string text)
		{
			Uri result;
			return System.Text.RegularExpressions.Regex.Matches(text, "(?im)^(?:HostUrl|ReferrerUrl)=(\\S+)").Select((Match m) => (!Uri.TryCreate(m.Groups[1].Value, UriKind.Absolute, out result)) ? "" : result.Host).Where((string h) => h.Length > 0)
				.Distinct()
				.ToList();
		}
	}
	public sealed class CheatContentModule : IScanModule
	{
		private sealed class Closure12_0
		{
			[TupleElementNames(new string[] { "Info", "Rank" })]
			public Dictionary<string, ValueTuple<FileInfo, int>> files;

			public int rank;

			public Stopwatch sw;

			public TimeSpan limit;

			public int skipped;

			public int jarsSkipped;

			public int read;

			public CheatContentModule self;

			public IReadOnlySet<string> known;

			public ConcurrentBag<Finding> found;

			internal void Run_AddInfo_0(FileInfo i)
			{
				try
				{
					bool jar = Hashable.Contains(i.Extension);
					if (i.Length < 262144000 && i.Length > ((!jar) ? 2048 : 0) && !Documents.Contains(i.Extension))
						files.TryAdd(i.FullName, new ValueTuple<FileInfo, int>(i, rank + ((!jar) ? 3 : 0)));
				}
				catch
				{
				}
			}

			internal void Run_Add_1(string f)
			{
				try
				{
					FileInfo i = new FileInfo(f);
					if (i.Exists)
						Run_AddInfo_0(i);
				}
				catch
				{
				}
			}

			internal void Run_AddDir_2(string d)
			{
				try
				{
					if (!Directory.Exists(d))
						return;
					foreach (FileInfo f in new DirectoryInfo(d).EnumerateFiles("*", Rec))
					{
						Run_AddInfo_0(f);
					}
				}
				catch
				{
				}
			}

		}

		private IEnumerable<string> _extraDirs;

		private Func<IReadOnlySet<string>> _onModrinth;

		private TimeSpan? _budget;

		private static readonly System.IO.EnumerationOptions Rec = new System.IO.EnumerationOptions
		{
			RecurseSubdirectories = true,
			MaxRecursionDepth = 5,
			IgnoreInaccessible = true,
			AttributesToSkip = FileAttributes.ReparsePoint
		};

		private static readonly HashSet<string> Hashable = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
		{
			".jar", ".exe", ".dll", ".zip", ".rar", ".7z", ".disabled", ".off", ".tmp", ".old",
			".bak"
		};

		private static readonly HashSet<string> Documents = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
		{
			".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub", ".apk", ".xpi", ".crx",
			".nupkg", ".vsix", ".whl"
		};

		private const long MaxFile = 262144000L;

		[TupleElementNames(new string[] { "Verdict", "Partly", "Known", "Sev", "Why" })]
		private readonly ConcurrentDictionary<string, ValueTuple<ValueTuple<Severity, string>?, bool, string>> verdicts;

		public string Name
		{
			get
			{
				return "File content analysis";
			}
		}

		public CheatContentModule(IEnumerable<string> extraDirs, Func<IReadOnlySet<string>> onModrinth, TimeSpan? budget = null)
		{
			_extraDirs = extraDirs;
			_onModrinth = onModrinth;
			_budget = budget;
			verdicts = new ConcurrentDictionary<string, ValueTuple<ValueTuple<Severity, string>?, bool, string>>();
		}

		private static bool IsZip(string f)
		{
			try
			{
				using (FileStream s = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
					return s.ReadByte() == 80 && s.ReadByte() == 75 && s.ReadByte() == 3 && s.ReadByte() == 4;
			}
			catch
			{
				return false;
			}
		}

		public IEnumerable<Finding> Run(ScanContext ctx)
		{
			Closure12_0 locals0 = new Closure12_0();
			locals0.self = this;
			locals0.files = new Dictionary<string, ValueTuple<FileInfo, int>>(StringComparer.OrdinalIgnoreCase);
			locals0.rank = 0;
			foreach (string f3 in JavaCommandLines().SelectMany(JarsIn))
			{
				locals0.Run_Add_1(f3);
				if (Directory.Exists(f3))
					locals0.Run_AddDir_2(f3);
			}
			foreach (GameDir g in ctx.GameDirs)
			{
				locals0.Run_AddDir_2(Path.Combine(g.Path, "versions"));
				try
				{
					foreach (string d3 in Directory.EnumerateDirectories(g.Path))
					{
						if (Path.GetFileName(d3).Contains("mods", StringComparison.OrdinalIgnoreCase))
							locals0.Run_AddDir_2(d3);
					}
				}
				catch
				{
				}
				try
				{
					foreach (string f2 in Directory.EnumerateFiles(g.Path))
					{
						locals0.Run_Add_1(f2);
					}
				}
				catch
				{
				}
			}
			locals0.rank = 1;
			foreach (string d2 in _extraDirs.Concat(DriveInfo.GetDrives().Where((DriveInfo d) => d.DriveType == DriveType.Removable && d.IsReady).Select((DriveInfo d) => d.RootDirectory.FullName)).Distinct(StringComparer.OrdinalIgnoreCase))
			{
				locals0.Run_AddDir_2(d2);
			}
			locals0.rank = 2;
			locals0.Run_AddDir_2(Environment.GetFolderPath(Environment.SpecialFolder.Personal));
			locals0.known = _onModrinth();
			locals0.limit = _budget ?? TimeSpan.FromSeconds(90.0);
			locals0.found = new ConcurrentBag<Finding>();
			locals0.read = 0;
			locals0.skipped = 0;
			locals0.jarsSkipped = 0;
			locals0.sw = Stopwatch.StartNew();
			Parallel.ForEach(Partitioner.Create(locals0.files.Values.OrderBy((ValueTuple<FileInfo, int> i) => i.Item2).ThenByDescending((ValueTuple<FileInfo, int> i) => i.Item1.LastWriteTimeUtc).Select((ValueTuple<FileInfo, int> i) => i.Item1), EnumerablePartitionerOptions.NoBuffering), new ParallelOptions
			{
				MaxDegreeOfParallelism = Math.Max(1, Environment.ProcessorCount / 2)
			}, delegate(FileInfo i)
			{
				if (locals0.sw.Elapsed > locals0.limit)
				{
					Interlocked.Increment(ref locals0.skipped);
					if (Hashable.Contains(i.Extension))
						Interlocked.Increment(ref locals0.jarsSkipped);
					return;
				}
				try
				{
					bool flag = IsZip(i.FullName);
					if (!flag && !Hashable.Contains(i.Extension))
						return;
					Interlocked.Increment(ref locals0.read);
					foreach (Finding current in locals0.self.Check(i, flag, locals0.known))
					{
						locals0.found.Add(current);
					}
				}
				catch
				{
				}
			});
			foreach (Finding item in locals0.found.OrderByDescending((Finding f) => f.Severity).ThenByDescending((Finding f) => f.Time))
			{
				yield return item;
			}
			yield return new Finding(Name, (locals0.jarsSkipped > 0) ? Severity.Low : Severity.Info, "File content analysis done", string.Format("{0} file(s) opened and compared with {1} known cheat fingerprints{2}", locals0.read, KnownCheats.Count, (locals0.skipped > 0) ? string.Format(" \u2014 TIME LIMIT: {0} jar/program(s) and {1} other file(s) not read, the oldest of Documents and Downloads first", locals0.jarsSkipped, locals0.skipped - locals0.jarsSkipped) : ""));
		}

		private IEnumerable<Finding> Check(FileInfo i, bool zip, IReadOnlySet<string> known)
		{
			string path = i.FullName;
			string sha = SignaturesModule.Sha(path);
			DateTimeOffset time = new DateTimeOffset(i.LastWriteTime);
			List<string> hosts = Origin.Hosts(path);
			string from = ((hosts.Count > 0) ? (" \u2014 downloaded from " + string.Join(", ", hosts)) : "");
			ValueTuple<string, bool>? valueTuple = KnownCheats.Find(sha);
			if (valueTuple.HasValue)
			{
				ValueTuple<string, bool> j = valueTuple.GetValueOrDefault();
				yield return new Finding(Name, j.Item2 ? Severity.Medium : Severity.High, "KNOWN CHEAT" + (j.Item2 ? " (source code)" : "") + ": " + j.Item1, path + " \u2014 exact file recognised by its fingerprint, whatever its name" + from, time, "trace");
				yield break;
			}
			string site = hosts.Select(KnownCheats.Domain).FirstOrDefault((string d) => d != null);
			if (site != null)
				yield return new Finding(Name, Severity.Medium, "\u00c0 v\u00e9rifier : fichier venant d'un site de client : " + i.Name, path + " \u2014 " + site, time, "trace");
			if (!zip)
				yield break;
			ValueTuple<ValueTuple<Severity, string>?, bool, string> orAdd = verdicts.GetOrAdd(sha ?? path, (string _) =>
			{
				JarInspector.Facts facts = JarInspector.Read(path);
				return (facts == null) ? new ValueTuple<ValueTuple<Severity, string>?, bool, string>(null, false, null) : new ValueTuple<ValueTuple<Severity, string>?, bool, string>(JarInspector.Judge(facts), facts.Truncated, facts.Known);
			});
			ValueTuple<Severity, string>? judged = orAdd.Item1;
			bool partly = orAdd.Item2;
			string client = orAdd.Item3;
			if (client != null)
				yield return new Finding(Name, Severity.High, "KNOWN CHEAT: " + client, path + " \u2014 recognised by its loader structure, whatever its name" + from, time, "trace");
			else
			{
				if (!judged.HasValue)
					yield break;
				ValueTuple<Severity, string> v = judged.GetValueOrDefault();
				if (!ModrinthApp.Owns(path) || v.Item2.Contains("module names"))
				{
					if (v.Item2.StartsWith("obfuscated") && hosts.Any((string h) => h.EndsWith("curseforge.com") || h.EndsWith("forgecdn.net")))
						v.Item1 = Severity.Low;
					if (known.Contains(path))
					{
						yield return new Finding(Name, Severity.Info, "Publi\u00e9 sur Modrinth, noms de modules dans le code : " + i.Name, path + " \u2014 " + v.Item2, time, "mod");
						yield break;
					}
					yield return new Finding(Name, v.Item1, "\u00c0 v\u00e9rifier : " + i.Name + (v.Item2.StartsWith("obfuscated") ? " (code illisible)" : " (code)"), path + " \u2014 " + v.Item2 + (partly ? " (partly read)" : "") + from, time, (v.Item1 >= Severity.Medium) ? "trace" : "mod");
				}
			}
		}

		private static IEnumerable<string> JavaCommandLines()
		{
			List<string> i = new List<string>();
			try
			{
				using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT CommandLine FROM Win32_Process WHERE Name='java.exe' OR Name='javaw.exe'"))
				{
					foreach (ManagementBaseObject item in s.Get())
					{
						string c = item["CommandLine"] as string;
						if (c != null)
							i.Add(c);
					}
				}
			}
			catch
			{
			}
			return i;
		}

		public static IEnumerable<string> JarsIn(string cmd)
		{
			foreach (Match i in System.Text.RegularExpressions.Regex.Matches(cmd, "(?:\"-javaagent:([^\"=]+)|-javaagent:\"([^\"=]+)|-javaagent:([^\\s\"=]+)|-jar\\s+\"([^\"]+)\"|-jar\\s+(\\S+))"))
			{
				yield return i.Groups.Cast<Group>().Skip(1).First((Group g) => g.Success)
					.Value;
			}
			foreach (Match j in System.Text.RegularExpressions.Regex.Matches(cmd, "(?:\"-Dfabric\\.addMods=([^\"]+)\"|-Dfabric\\.addMods=\"([^\"]+)\"|-Dfabric\\.addMods=(\\S+))"))
			{
				string[] array = j.Groups.Cast<Group>().Skip(1).First((Group g) => g.Success)
					.Value.Split(';', StringSplitOptions.RemoveEmptyEntries);
				for (int k = 0; k < array.Length; k++)
				{
					yield return array[k];
				}
			}
		}
	}
	public static class Correlator
	{
		public static IEnumerable<Finding> Run(IReadOnlyList<Finding> all, TimeSpan window)
		{
			List<Finding> conns = all.Where((Finding f) => f.Kind == "connection" && f.Time.HasValue).ToList();
			foreach (Finding t in all.Where((Finding f) => f.Kind == "trace" && f.Time.HasValue && f.Severity >= Severity.Medium))
			{
				ValueTuple<Finding, TimeSpan> valueTuple = conns.Select((Finding c) => new ValueTuple<Finding, TimeSpan>(c, (c.Time.Value - t.Time.Value).Duration())).OrderBy((ValueTuple<Finding, TimeSpan> x) => x.Item2).FirstOrDefault();
				Finding c2 = valueTuple.Item1;
				TimeSpan delta = valueTuple.Item2;
				if ((object)c2 != null && !(delta > window))
					yield return new Finding("Correlation", (t.Severity == Severity.High) ? Severity.High : Severity.Info, string.Format("{0} {1} min from an elysiasmp connection", t.Title, (int)delta.TotalMinutes), t.Evidence + "  <->  " + c2.Evidence, t.Time, "correlation");
			}
		}
	}
	public static class DiscordWebhook
	{
		private static readonly HttpClient Http = new HttpClient
		{
			Timeout = TimeSpan.FromSeconds(60.0)
		};

		private const int MaxFile = 7500000;

		private static readonly Regex UrlRxCache = new Regex("^https://(?:(?:ptb|canary)\\.)?discord(?:app)?\\.com/api/(?:v\\d+/)?webhooks/\\d+/[\\w-]+$");

		private static Regex UrlRx()
		{
			return UrlRxCache;
		}

		public static bool IsValidUrl(string url)
		{
			if (url != null)
				return UrlRx().IsMatch(url.Trim());
			return false;
		}

		private static string Cut(string s, int n)
		{
			if (s.Length > n)
				return s.Substring(0, n - 1) + "\u2026";
			return s;
		}

		public static string Summary(IReadOnlyList<Finding> all)
		{
			StringBuilder sb = new StringBuilder();
			foreach (Finding f2 in all.Where((Finding f) => f.Severity >= Severity.Medium).GroupBy((Finding f) => new ValueTuple<string, string>(f.Module, f.Title)).Select((IGrouping<ValueTuple<string, string>, Finding> g) => g.First())
				.OrderByDescending((Finding f) => f.Severity)
				.ThenBy((Finding f) => f.Time)
				.Take(12))
			{
				string line = "**" + f2.Severity.Label() + "** \u00b7 " + Cut(f2.Title, 100) + "\n`" + Cut(f2.Evidence.Replace('`', '\''), 140) + "`\n";
				if (sb.Length + line.Length > 3800)
					break;
				sb.Append(line);
			}
			if (sb.Length != 0)
				return sb.ToString();
			return "Aucun cheat connu, rien \u00e0 v\u00e9rifier.";
		}

		public static string BuildPayload(IReadOnlyList<Finding> all, ReportMeta meta)
		{
			Verdict v = Scoring.Score(all);
			List<Finding> conns = all.Where((Finding f) => f.Kind == "connection" && f.Time.HasValue).OrderBy((Finding f) => f.Time).ToList();
			string title = "Rapport SS : " + v.Label;
			string description = Summary(all);
			int color = ((v.High > 0) ? 16735319 : ((v.Medium > 0) ? 16753210 : ((v.Low > 0) ? 13154426 : 6017419)));
			string timestamp = meta.At.UtcDateTime.ToString("o");
			var footer = new
			{
				text = "Elysia SS 0.6.0 \u00b7 lecture seule" + (string.IsNullOrWhiteSpace(meta.Note) ? "" : (" \u00b7 " + Cut(meta.Note, 80)))
			};
			var obj = new[]
			{
				new
				{
					name = "Cheats connus / \u00c0 v\u00e9rifier / Faibles",
					value = string.Format("{0} / {1} / {2}", v.High, v.Medium, v.Low),
					inline = true
				},
				null,
				null
			};
			object value;
			if (conns.Count != 0)
				value = string.Format("{0}, derni\u00e8re {1:yyyy-MM-dd HH:mm}", conns.Count, conns[conns.Count - 1].Time);
			else
				value = "aucune";
			obj[1] = new
			{
				name = "Connexions elysiasmp",
				value = (string)value,
				inline = true
			};
			obj[2] = new
			{
				name = "Analyse",
				value = string.Format("{0} \u00b7 {1} instance(s)", meta.Admin ? "administrateur" : "sans droits admin (analyse partielle)", meta.Instances),
				inline = true
			};
			var embed = new
			{
				title = title,
				description = description,
				color = color,
				timestamp = timestamp,
				footer = footer,
				fields = obj
			};
			return JsonSerializer.Serialize(new
			{
				username = "Elysia SS",
				allowed_mentions = new
				{
					parse = Array.Empty<string>()
				},
				embeds = new[] { embed }
			});
		}

		public static async Task<string> SendAsync(string url, IReadOnlyList<Finding> all, ReportMeta meta, CancellationToken ct = default(CancellationToken))
		{
			if (!IsValidUrl(url))
				return "URL de webhook invalide (attendu : https://discord.com/api/webhooks/\u2026).";
			byte[] html = Encoding.UTF8.GetBytes(ReportBuilder.Html(all, meta));
			if (html.Length > 7500000)
				html = Encoding.UTF8.GetBytes(ReportBuilder.Html(all, meta, false));
			using (MultipartFormDataContent form = new MultipartFormDataContent { 
			{
				new StringContent(BuildPayload(all, meta), Encoding.UTF8, "application/json"),
				"payload_json"
			} })
			{
				ByteArrayContent file = new ByteArrayContent(html);
				file.Headers.ContentType = new MediaTypeHeaderValue("text/html");
				form.Add(file, "files[0]", string.Format("rapport-ss-{0:yyyyMMdd-HHmm}.html", meta.At));
				try
				{
					using (HttpResponseMessage r = await Http.PostAsync(url.Trim(), form, ct))
					{
						if (r.IsSuccessStatusCode)
							return null;
						object arg = (int)r.StatusCode;
						return string.Format("Discord a r\u00e9pondu {0} : {1}", arg, Cut(await r.Content.ReadAsStringAsync(ct), 200));
					}
				}
				catch (Exception e)
				{
					return "Envoi impossible : " + e.Message;
				}
			}
		}
	}
	public sealed class StreamProofModule : IScanModule
	{
		private delegate bool EnumProc(IntPtr h, IntPtr l);

		private struct RECT
		{
			public int L;

			public int T;

			public int R;

			public int B;
		}

		private static readonly Regex Legit = new Regex("^(1password|keepass.*|bitwarden|dashlane|lastpass|nordpass|proton ?pass)$", RegexOptions.IgnoreCase);

		private static readonly Regex OverlayOk = new Regex("^(discord.*|nvcontainer|nvidia.*|steam.*|gameoverlayui.*|medal.*|obs.*|overwolf.*|rtss|msiafterburner|xboxgamebar|gamebar.*|explorer|textinputhost|shellexperiencehost|searchhost|startmenuexperiencehost|lghub.*|razer.*|chrome|msedge|firefox|opera.*|brave|applicationframehost|systemsettings|ctfmon|dwm|lockapp|widgets|powertoys.*|snippingtool|screenclippinghost|sharex|rainmeter|msedgewebview2|teams|ms-teams|spotify|nahimic.*|icue|steelseries.*|amdrsserv|radeonsoftware|copilot|claude|code|elysiass)$", RegexOptions.IgnoreCase);

		public string Name
		{
			get
			{
				return "Stream-proof windows";
			}
		}

		[DllImport("user32.dll")]
		private static extern bool EnumWindows(EnumProc p, IntPtr l);

		[DllImport("user32.dll")]
		private static extern bool IsWindowVisible(IntPtr h);

		[DllImport("user32.dll")]
		private static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);

		[DllImport("user32.dll")]
		private static extern bool GetWindowDisplayAffinity(IntPtr h, out uint a);

		[DllImport("user32.dll")]
		private static extern int GetWindowLong(IntPtr h, int i);

		[DllImport("user32.dll")]
		private static extern bool GetWindowRect(IntPtr h, out RECT r);

		[DllImport("user32.dll", CharSet = CharSet.Unicode)]
		private static extern int GetWindowText(IntPtr h, StringBuilder s, int n);

		public IEnumerable<Finding> Run(ScanContext ctx)
		{
			List<Finding> found = new List<Finding>();
			int hidden = 0;
			int overlays = 0;
			EnumWindows(delegate(IntPtr h, IntPtr _)
			{
				try
				{
					if (!IsWindowVisible(h))
						return true;
					uint pid;
					GetWindowThreadProcessId(h, out pid);
					if (pid == StaticCompat.get_ProcessId())
						return true;
					string text = string.Format("PID {0}", pid);
					string text2 = "";
					try
					{
						using (Process process = Process.GetProcessById((int)pid))
						{
							text = process.ProcessName;
							ProcessModule mainModule = process.MainModule;
							text2 = ((mainModule != null) ? mainModule.FileName : null) ?? "";
						}
					}
					catch
					{
					}
					StringBuilder stringBuilder = new StringBuilder(256);
					GetWindowText(h, stringBuilder, 256);
					RECT r;
					GetWindowRect(h, out r);
					int num = r.R - r.L;
					int num2 = r.B - r.T;
					int windowLong = GetWindowLong(h, -20);
					bool flag = (windowLong & 8) != 0;
					bool flag2 = ((uint)windowLong & 0x20u) != 0 && (windowLong & 0x80000) != 0;
					uint a;
					GetWindowDisplayAffinity(h, out a);
					string text3 = ((stringBuilder.Length == 0) ? "(no title)" : stringBuilder.ToString());
					if (a != 0)
					{
						hidden++;
						Severity severity = ((!Legit.IsMatch(text)) ? ((!text.StartsWith("java", StringComparison.OrdinalIgnoreCase) && !(flag && flag2)) ? Severity.Low : Severity.Medium) : Severity.Info);
						found.Add(new Finding(Name, severity, "Window hidden from screen capture: " + text + ".exe", string.Format("\"{0}\" \u2014 {1} \u2014 {2}x{3} \u2014 {4}. The staff cannot see it in a screenshare: ask the player to show it.", text3, (a == 17) ? "invisible to capture" : "shown black in capture", num, num2, text2)));
					}
					else if (flag && flag2 && num >= 300 && num2 >= 200 && !OverlayOk.IsMatch(text))
					{
						overlays++;
						found.Add(new Finding(Name, (!text.StartsWith("java", StringComparison.OrdinalIgnoreCase)) ? Severity.Low : Severity.Medium, "Transparent overlay over the screen: " + text + ".exe", string.Format("\"{0}\" \u2014 {1}x{2} \u2014 {3}. Click-through window laid over the game (possible ESP/HUD).", text3, num, num2, text2)));
					}
				}
				catch
				{
				}
				return true;
			}, IntPtr.Zero);
			foreach (Finding item in found)
			{
				yield return item;
			}
			yield return new Finding(Name, Severity.Info, "Stream-proof check done", string.Format("{0} window(s) hidden from capture, {1} unknown overlay(s)", hidden, overlays));
		}
	}
	public sealed class GameLogsModule : IScanModule
	{
		private static readonly Regex Cheat = new Regex("(meteordevelopment\\.|net\\.wurstclient|net\\.ccbluex|dev\\.boze\\.|org\\.rusherhack|^\\t+- (meteor-client|wurst|liquidbounce|rusherhack|thunderhack|bleachhack|boze|aristois|phobos|konas|earthhack)\\b)", RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.Compiled);

		private static readonly Regex Toggle = new Regex("\\b(toggled|enabled|disabled)\\b[^\\r\\n]{0,30}\\b(KillAura|Kill Aura|TriggerBot|AimAssist|AutoCrystal|CrystalAura|AnchorAura|AutoTotem|Scaffold|Flight|NoFall|XRay|X-Ray|Freecam|AutoClicker)\\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

		private static readonly Regex ModLine = new Regex("^\\t- ([A-Za-z0-9_\\-\\.]+) ", RegexOptions.Compiled);

		private static readonly Regex Builtin = new Regex("^(minecraft|java|fabricloader|quilt_loader|mixinextras|fabric-api-base)$", RegexOptions.IgnoreCase);

		public string Name
		{
			get
			{
				return "Game logs";
			}
		}

		private static string Read(string file)
		{
			try
			{
				using (FileStream fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
				{
					if (fs.Length > 40000000)
						return "";
					using (Stream st = (file.EndsWith(".gz", StringComparison.OrdinalIgnoreCase) ? ((Stream)new GZipStream(fs, CompressionMode.Decompress)) : ((Stream)fs)))
						using (StreamReader sr = new StreamReader(st, Encoding.UTF8, true))
							return sr.ReadToEnd();
				}
			}
			catch
			{
				return "";
			}
		}

		private static string Line(string t, int i)
		{
			int a = t.LastIndexOf('\n', i) + 1;
			int b = t.IndexOf('\n', i);
			if (b < 0)
				b = t.Length;
			int num = a;
			string j = t.Substring(num, b - num).Trim();
			if (j.Length <= 220)
				return j;
			return j.Substring(0, 220) + "\u2026";
		}

		private static Match First(Regex rx, string text)
		{
			Match i = rx.Match(text);
			while (i.Success)
			{
				if (!Line(text, i.Index).Contains("[CHAT]", StringComparison.Ordinal))
					return i;
				i = i.NextMatch();
			}
			return null;
		}

		private static IEnumerable<string> ModIds(string jar)
		{
			List<string> ids = new List<string>();
			try
			{
				using (ZipArchive z = ZipFile.OpenRead(jar))
				{
					string[] array = new string[3] { "fabric.mod.json", "quilt.mod.json", "META-INF/mods.toml" };
					foreach (string j in array)
					{
						ZipArchiveEntry e = z.GetEntry(j);
						if (e == null)
							continue;
						using (StreamReader r = new StreamReader(e.Open()))
						{
							foreach (Match i in System.Text.RegularExpressions.Regex.Matches(r.ReadToEnd(), j.EndsWith("toml") ? "modId\\s*=\\s*\"([^\"]+)\"" : "\"id\"\\s*:\\s*\"([^\"]+)\""))
							{
								ids.Add(i.Groups[1].Value.ToLowerInvariant());
							}
						}
					}
				}
			}
			catch
			{
			}
			return ids;
		}

		public IEnumerable<Finding> Run(ScanContext ctx)
		{
			DateTime since = DateTime.Now.AddDays(-7.0);
			foreach (GameDir g in ctx.GameDirs)
			{
				string logs = Path.Combine(g.Path, "logs");
				string crash = Path.Combine(g.Path, "crash-reports");
				List<string> files = new List<string>();
				try
				{
					if (Directory.Exists(logs))
						files.AddRange(Directory.EnumerateFiles(logs).Where((string f) => f.EndsWith(".log") || f.EndsWith(".log.gz")));
					if (Directory.Exists(crash))
						files.AddRange(Directory.EnumerateFiles(crash, "*.txt"));
				}
				catch
				{
				}
				foreach (string f2 in files.Where((string f) => File.GetLastWriteTime(f) >= since))
				{
					string text = Read(f2);
					if (text.Length == 0)
						continue;
					DateTime t = File.GetLastWriteTime(f2);
					Match k = First(Cheat, text);
					if (k != null)
						yield return new Finding(Name, Severity.Medium, "\u00c0 v\u00e9rifier : nom de client dans un log du jeu : " + k.Value.Trim(), f2 + " (" + g.Launcher + ") \u2014 line: " + Line(text, k.Index), t, "trace");
					Match tg = First(Toggle, text);
					if (tg != null)
						yield return new Finding(Name, Severity.Medium, "\u00c0 v\u00e9rifier : module activ\u00e9 dans un log du jeu : " + tg.Value.Trim(), f2 + " (" + g.Launcher + ") \u2014 line: " + Line(text, tg.Index), t, "trace");
					if (!f2.EndsWith("latest.log", StringComparison.OrdinalIgnoreCase))
						continue;
					List<string> loaded = new List<string>();
					bool inList = false;
					string[] array = text.Split('\n');
					for (int l = 0; l < array.Length; l++)
					{
						string j = array[l].TrimEnd('\r');
						if (System.Text.RegularExpressions.Regex.IsMatch(j, "Loading \\d+ mods:"))
						{
							inList = true;
							loaded.Clear();
						}
						else if (inList)
						{
							Match mm = ModLine.Match(j);
							if (mm != null && mm.Success)
								loaded.Add(mm.Groups[1].Value.ToLowerInvariant());
							else if (!j.StartsWith('\t'))
							{
								inList = false;
							}
						}
					}
					if (loaded.Count == 0)
						continue;
					HashSet<string> present = new HashSet<string>();
					try
					{
						foreach (string i in Directory.EnumerateFiles(Path.Combine(g.Path, "mods"), "*.jar", SearchOption.AllDirectories))
						{
							present.UnionWith(ModIds(i));
						}
					}
					catch
					{
					}
					List<string> missing = loaded.Where((string id) => !Builtin.IsMatch(id) && !System.Text.RegularExpressions.Regex.IsMatch(id, "^fabric-[a-z0-9-]+-v\\d+$") && !present.Contains(id)).ToList();
					bool dev = false;
					System.IO.DirectoryInfo d = Directory.GetParent(g.Path);
					while (d != null && !dev)
					{
						dev = File.Exists(Path.Combine(d.FullName, "build.gradle")) || File.Exists(Path.Combine(d.FullName, "build.gradle.kts"));
						d = d.Parent;
					}
					if (missing.Count > 0)
						yield return new Finding(Name, dev ? Severity.Low : Severity.Medium, (dev ? "Development run, mods loaded from outside the mods folder" : "Mods loaded by the game but deleted since") + ": " + string.Join(", ", missing.Take(10)), f2 + ": these mods are in the launch log but their jar is not in the mods folder (" + g.Launcher + ").", t, "trace");
				}
			}
		}
	}
	public sealed class MacrosModule : IScanModule
	{
		private static readonly Regex ClickProg = new Regex("(auto.?click|clicker|op.?auto|gs.?auto|tinytask|jitbit|pulover)", RegexOptions.IgnoreCase);

		private static readonly Regex MouseSoft = new Regex("^(lghub|lghub_agent|razer.*|rzsynapse.*|steelseriesgg|bloody\\d*|glorious.*|roccat.*|ngenuity.*)$", RegexOptions.IgnoreCase);

		private static readonly Regex Click = new Regex("(^\\s*(Click|MouseClick|ControlClick)\\b|\\bClick\\s*\\(|\\bSend(Input|Play|Event)?\\b[^\\r\\n]{0,40}\\{\\s*(Click|LButton|RButton)|\\bPress(AndRelease)?MouseButton\\s*\\(|\\bmouse_event\\b|\\bpyautogui\\.click|\\bmouse\\.click)", RegexOptions.IgnoreCase | RegexOptions.Multiline);

		private static readonly Regex Loop = new Regex("(^\\s*(Loop|While|SetTimer|repeat|for|Do)\\b|\\bwhile\\s*\\(|\\bwhile\\s+true|\\bSetTimer\\b)", RegexOptions.IgnoreCase | RegexOptions.Multiline);

		private static readonly Regex Held = new Regex("(GetKeyState\\s*\\(?\\s*\"?(LButton|RButton|XButton[12])|IsMouseButtonPressed\\s*\\(|^\\s*[~$*!^+#]*(LButton|RButton|XButton1|XButton2|MButton)(\\s+up)?\\s*::)", RegexOptions.IgnoreCase | RegexOptions.Multiline);

		private static readonly Regex Rand = new Regex("(\\bRandom\\b|math\\.random|random\\.(uniform|randint))", RegexOptions.IgnoreCase);

		public string Name
		{
			get
			{
				return "Macros and autoclickers";
			}
		}

		[return: TupleElementNames(new string[] { "Sev", "Why" })]
		public static ValueTuple<Severity, string>? Analyse(string t)
		{
			bool click = Click.IsMatch(t);
			bool loop = Loop.IsMatch(t);
			bool held = Held.IsMatch(t);
			if (click && (loop || held))
				return new ValueTuple<Severity, string>(Severity.Medium, "sends mouse clicks in a loop" + (held ? " while a mouse button is held" : "") + (Rand.IsMatch(t) ? ", with a random delay to look human" : ""));
			if (click)
				return new ValueTuple<Severity, string>(Severity.Low, "sends mouse clicks");
			return null;
		}

		private static string Text(string f)
		{
			try
			{
				long length = new FileInfo(f).Length;
				bool flag = ((length > 4000000 || length == 0L) ? true : false);
				return flag ? "" : File.ReadAllText(f, StaticCompat.get_Latin1());
			}
			catch
			{
				return "";
			}
		}

		public IEnumerable<Finding> Run(ScanContext ctx)
		{
			HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
			Dictionary<int, string> cmds = new Dictionary<int, string>();
			try
			{
				using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT ProcessId, CommandLine FROM Win32_Process"))
				{
					foreach (ManagementObject o in s.Get())
					{
						int key = Convert.ToInt32(o["ProcessId"]);
						object obj = o["CommandLine"];
						cmds[key] = ((obj != null) ? obj.ToString() : null) ?? "";
					}
				}
			}
			catch
			{
			}
			Process[] processes = Process.GetProcesses();
			foreach (Process p in processes)
			{
				string path = null;
				try
				{
					ProcessModule mainModule = p.MainModule;
					path = ((mainModule != null) ? mainModule.FileName : null);
				}
				catch
				{
				}
				string name = p.ProcessName;
				if (name.StartsWith("autohotkey", StringComparison.OrdinalIgnoreCase))
				{
					Match i = System.Text.RegularExpressions.Regex.Match(cmds.GetValueOrDefault(p.Id, ""), "\"?([^\"]+\\.ahk2?)\"?", RegexOptions.IgnoreCase);
					string scr = ((i != null && i.Success) ? i.Groups[1].Value : null);
					seen.Add(scr ?? "");
					ValueTuple<Severity, string>? a2 = ((scr != null && File.Exists(scr)) ? Analyse(Text(scr)) : null);
					yield return new Finding(Name, a2.HasValue ? a2.GetValueOrDefault().Item1 : Severity.Medium, "AutoHotkey script RUNNING: " + ((scr == null) ? "unknown script" : Path.GetFileName(scr)), string.Format("PID {0} {1} \u2014 {2}", p.Id, scr, (a2.HasValue ? a2.GetValueOrDefault().Item2 : null) ?? "may remap keys: ask the player to close it and show it"), null, "process");
				}
				else if (ClickProg.IsMatch(name) || (path != null && ClickProg.IsMatch(Path.GetFileName(path))))
				{
					yield return new Finding(Name, Severity.Medium, "Autoclicker RUNNING: " + name, string.Format("PID {0} {1}", p.Id, path), null, "process");
				}
				else if (MouseSoft.IsMatch(name))
				{
					yield return new Finding(Name, Severity.Info, "Mouse software open: " + name, "May hold macros: ask the player to open its Macros / Assignments tab.");
				}
			}
			IEnumerable<string> roots = Scanner.ExtraDirs().Append(Environment.GetFolderPath(Environment.SpecialFolder.Personal)).Append(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData))
				.Distinct(StringComparer.OrdinalIgnoreCase);
			System.IO.EnumerationOptions opt = new System.IO.EnumerationOptions
			{
				RecurseSubdirectories = true,
				MaxRecursionDepth = 4,
				IgnoreInaccessible = true,
				AttributesToSkip = FileAttributes.ReparsePoint
			};
			int j = 0;
			foreach (string root in roots)
			{
				IEnumerable<string> files;
				try
				{
					files = Directory.EnumerateFiles(root, "*.*", opt).Where((string f) => System.Text.RegularExpressions.Regex.IsMatch(f, "\\.(ahk2?|ah2|amc2?|mcr|pmc|lua|au3)$", RegexOptions.IgnoreCase));
				}
				catch
				{
					continue;
				}
				foreach (string f2 in files)
				{
					if (seen.Contains(f2) || j >= 60)
						continue;
					bool recent = File.GetLastWriteTime(f2) >= DateTime.Now.AddDays(-30.0);
					bool isMacroFile = !f2.EndsWith(".lua", StringComparison.OrdinalIgnoreCase) && !f2.EndsWith(".ahk", StringComparison.OrdinalIgnoreCase) && !f2.EndsWith(".ahk2", StringComparison.OrdinalIgnoreCase) && !f2.EndsWith(".au3", StringComparison.OrdinalIgnoreCase);
					ValueTuple<Severity, string>? a = (isMacroFile ? null : Analyse(Text(f2)));
					if (!f2.EndsWith(".lua", StringComparison.OrdinalIgnoreCase) || System.Text.RegularExpressions.Regex.IsMatch(Text(f2), "PressMouseButton|PressAndReleaseMouseButton|MoveMouseRelative"))
					{
						j++;
						if (a.HasValue)
						{
							ValueTuple<Severity, string> r = a.GetValueOrDefault();
							yield return new Finding(Name, (r.Item1 == Severity.Medium && !recent) ? Severity.Low : r.Item1, "Macro script: " + Path.GetFileName(f2), string.Format("{0} \u2014 {1} \u2014 modified {2:yyyy-MM-dd}", f2, r.Item2, File.GetLastWriteTime(f2)), File.GetLastWriteTime(f2), "trace");
						}
						else if (isMacroFile)
						{
							yield return new Finding(Name, recent ? Severity.Low : Severity.Info, "Recorded macro file: " + Path.GetFileName(f2), string.Format("{0} \u2014 recorded mouse/keyboard macro \u2014 modified {1:yyyy-MM-dd}", f2, File.GetLastWriteTime(f2)), File.GetLastWriteTime(f2), "trace");
						}
					}
				}
			}
		}
	}
	public sealed class ModrinthModule : IScanModule
	{
		private static readonly HttpClient Http = new HttpClient
		{
			Timeout = TimeSpan.FromSeconds(20.0)
		};

		public string Name
		{
			get
			{
				return "Modrinth check";
			}
		}

		private IReadOnlySet<string> initialKnownPaths = new HashSet<string>();

		public IReadOnlySet<string> KnownPaths { get { return initialKnownPaths; } private set { initialKnownPaths = value; } }


		public IEnumerable<Finding> Run(ScanContext ctx)
		{
			Dictionary<string, string> byHash = new Dictionary<string, string>();
			List<ValueTuple<string, string>> paths = new List<ValueTuple<string, string>>();
			foreach (GameDir g in ctx.GameDirs)
			{
				IEnumerable<string> jars;
				try
				{
					jars = Directory.EnumerateFiles(Path.Combine(g.Path, "mods"), "*.jar", SearchOption.AllDirectories).Where((string j) => !j.Contains("\\dependencies\\", StringComparison.OrdinalIgnoreCase)).ToList();
				}
				catch
				{
					continue;
				}
				foreach (string i in jars)
				{
					try
					{
						string h2 = StaticCompat.ToHexString(StaticCompat.HashData(File.ReadAllBytes(i))).ToLowerInvariant();
						byHash[h2] = i;
						paths.Add(new ValueTuple<string, string>(h2, i));
					}
					catch
					{
					}
				}
			}
			if (byHash.Count == 0)
				yield break;
			HashSet<string> known = new HashSet<string>();
			string error = null;
			foreach (string[] chunk in byHash.Keys.Chunk(200))
			{
				try
				{
					using (HttpRequestMessage req = new HttpRequestMessage(HttpMethod.Post, "https://api.modrinth.com/v2/version_files")
					{
						Content = new StringContent(JsonSerializer.Serialize(new
						{
							hashes = chunk,
							algorithm = "sha1"
						}), Encoding.UTF8, "application/json")
					})
					{
						req.Headers.UserAgent.ParseAdd("ElysiaSS/0.6.0");
						using (HttpResponseMessage r = Http.Send(req))
						{
							if (!r.IsSuccessStatusCode)
							{
								error = string.Format("HTTP {0}", (int)r.StatusCode);
								break;
							}
							using (JsonDocument doc = JsonDocument.Parse(r.Content.ReadAsStream()))
							{
								foreach (JsonProperty p2 in doc.RootElement.EnumerateObject())
								{
									known.Add(p2.Name.ToLowerInvariant());
								}
							}
						}
					}
				}
				catch (Exception ex)
				{
					error = ex.Message;
					break;
				}
			}
			KnownPaths = paths.Where((ValueTuple<string, string> p) => known.Contains(p.Item1)).Select((ValueTuple<string, string> p) => p.Item2).ToHashSet(StringComparer.OrdinalIgnoreCase);
			if (error != null)
			{
				yield return new Finding(Name, Severity.Info, "Modrinth check skipped", error + " (offline?)");
				yield break;
			}
			foreach (KeyValuePair<string, string> item in byHash.Where((KeyValuePair<string, string> kv) => !known.Contains(kv.Key)))
			{
				string k;
				string v;
				item.Deconstruct(out k, out v);
				string h = k;
				string path = v;
				yield return new Finding(Name, Severity.Info, "Mod unknown to Modrinth: " + Path.GetFileName(path), path + " \u2014 sha1 " + h + " \u2014 not a Modrinth release (CurseForge-only, private build or cheat): have it inspected.", File.GetLastWriteTime(path), "mod");
			}
			yield return new Finding(Name, Severity.Info, "Modrinth check done", string.Format("{0}/{1} jar(s) recognised (only their SHA-1 was sent to api.modrinth.com)", known.Count, byHash.Count));
		}
	}
	public static class ModrinthApp
	{
		private static readonly System.Text.RegularExpressions.Regex Own = new System.Text.RegularExpressions.Regex("(^|\\\\meta\\\\launcher-files\\\\|\\\\Temp\\\\\\.tmp[a-z0-9]{6}\\\\)theseus(-[0-9a-f]{40})?\\.jar$", RegexOptions.IgnoreCase);

		public static bool Owns(string path)
		{
			return Own.IsMatch(path);
		}
	}
	public static class Forensics
	{
		public const string ModuleName = "Windows forensics";

		public static bool IsAdmin()
		{
			return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
		}

		public static Finding Hit(Signatures sigs, string source, string path, DateTimeOffset? time)
		{
			string name = Path.GetFileNameWithoutExtension(path.TrimEnd('\\'));
			if (!string.IsNullOrEmpty(name))
			{
				ValueTuple<SigEntry, Severity, string>? valueTuple = sigs.MatchName(name);
				if (valueTuple.HasValue)
				{
					ValueTuple<SigEntry, Severity, string> i = valueTuple.GetValueOrDefault();
					return new Finding("Windows forensics", i.Item2, "Trace of " + i.Item1.Name + " (" + source + ")", path + " \u2014 " + i.Item3, time, "trace");
				}
			}
			return null;
		}

		public static Finding JarOrHit(Signatures sigs, string source, string path, DateTimeOffset? time)
		{
			Finding finding = Hit(sigs, source, path, time);
			if ((object)finding == null)
			{
				if (!path.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) || ModrinthApp.Owns(path))
					return null;
				finding = new Finding("Windows forensics", Severity.Info, ".jar not in signature list (" + source + ")", path, time, "jar");
			}
			return finding;
		}

		public static Finding Skipped(string what, string why)
		{
			return new Finding("Windows forensics", Severity.Info, what + " not analysed", why);
		}

		public static DateTimeOffset? FileTime(long ft)
		{
			if (ft <= 0 || ft >= 2650467743999999999L)
				return null;
			return DateTimeOffset.FromFileTime(ft);
		}

		public static string Rot13(string s)
		{
			return StaticCompat.Create(s.Length, s, delegate(Span<char> span, string src)
			{
				for (int i = 0; i < src.Length; i++)
				{
					char c = src[i];
					span[i] = ((c >= 'a' && c <= 'z') ? ((char)(97 + (c - 97 + 13) % 26)) : ((c >= 'A' && c <= 'Z') ? ((char)(65 + (c - 65 + 13) % 26)) : c));
				}
			});
		}

		public static IEnumerable<string> SafeFiles(string dir, string pattern)
		{
			try
			{
				return Directory.EnumerateFiles(dir, pattern).ToList();
			}
			catch
			{
				return Array.Empty<string>();
			}
		}
	}
	public sealed class PrefetchModule : IScanModule
	{
		private Signatures _sigs;

		private string _dir;

		public string Name
		{
			get
			{
				return "Prefetch";
			}
		}

		public PrefetchModule(Signatures sigs, string dir = "C:\\Windows\\Prefetch")
		{
			_sigs = sigs;
			_dir = dir;
		}

		public IEnumerable<Finding> Run(ScanContext ctx)
		{
			if (!Directory.Exists(_dir))
			{
				yield return Forensics.Skipped("Prefetch", "folder missing (Prefetch disabled, or an SSD with the service off \u2014 itself worth noting)");
				yield break;
			}
			List<string> files = null;
			try
			{
				files = Directory.EnumerateFiles(_dir, "*.pf").ToList();
			}
			catch
			{
			}
			if (files == null)
			{
				yield return Forensics.Skipped("Prefetch", "access denied, run as administrator");
				yield break;
			}
			foreach (string f in files)
			{
				string i = Path.GetFileNameWithoutExtension(f);
				string exe = (i.Contains('-') ? i.Substring(0, i.LastIndexOf('-')) : i);
				Finding h = Forensics.Hit(_sigs, "Prefetch", exe, File.GetLastWriteTime(f));
				if ((object)h != null)
				{
					Finding finding = Compat.Copy(h);
					finding.Evidence = string.Format("{0} \u2014 first seen {1:yyyy-MM-dd HH:mm}, last run {2:yyyy-MM-dd HH:mm}", f, File.GetCreationTime(f), File.GetLastWriteTime(f));
					yield return finding;
				}
			}
		}
	}
	public sealed class RegistryExecutionModule : IScanModule
	{
		private Signatures _sigs;

		public string Name
		{
			get
			{
				return "Registry execution history";
			}
		}

		public RegistryExecutionModule(Signatures sigs)
		{
			_sigs = sigs;
		}

		public IEnumerable<Finding> Run(ScanContext ctx)
		{
			foreach (Finding item in UserAssist())
			{
				yield return item;
			}
			foreach (Finding item2 in Bam())
			{
				yield return item2;
			}
			foreach (Finding item3 in NamesOnly("MuiCache", Registry.CurrentUser, "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache", true))
			{
				yield return item3;
			}
			foreach (Finding item4 in NamesOnly("Compatibility Assistant", Registry.CurrentUser, "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store"))
			{
				yield return item4;
			}
			foreach (Finding item5 in NamesOnly("AppCompat Layers", Registry.CurrentUser, "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers"))
			{
				yield return item5;
			}
		}

		private IEnumerable<Finding> UserAssist()
		{
			using (RegistryKey root = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist"))
			{
				string[] array = ((root != null) ? root.GetSubKeyNames() : null) ?? Array.Empty<string>();
				foreach (string guid in array)
				{
					using (RegistryKey count = root.OpenSubKey(guid + "\\Count"))
					{
						string[] array2 = ((count != null) ? count.GetValueNames() : null) ?? Array.Empty<string>();
						foreach (string v in array2)
						{
							string path = Forensics.Rot13(v);
							byte[] d = count.GetValue(v) as byte[];
							if (d != null && d.Length >= 68)
							{
								Finding h = Forensics.Hit(_sigs, "UserAssist", path, Forensics.FileTime(BitConverter.ToInt64(d, 60)));
								if ((object)h != null)
								{
									uint runs = BitConverter.ToUInt32(d, 4);
									Finding finding = Compat.Copy(h);
									finding.Evidence = string.Format("{0} \u2014 run {1} time(s)", path, runs);
									finding.Severity = ((runs != 0) ? h.Severity : Severity.Info);
									yield return finding;
								}
							}
						}
					}
				}
			}
		}

		private IEnumerable<Finding> Bam()
		{
			RegistryKey root = null;
			try
			{
				root = Registry.LocalMachine.OpenSubKey("SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings");
			}
			catch
			{
			}
			if (root == null)
			{
				yield return Forensics.Skipped("BAM", "key missing or access denied, run as administrator");
				yield break;
			}
			using (root)
			{
				string[] subKeyNames = root.GetSubKeyNames();
				foreach (string sid in subKeyNames)
				{
					using (RegistryKey i = root.OpenSubKey(sid))
					{
						string[] array = ((i != null) ? i.GetValueNames() : null) ?? Array.Empty<string>();
						foreach (string v in array)
						{
							byte[] d = i.GetValue(v) as byte[];
							if (d != null && d.Length >= 8)
							{
								Finding h = Forensics.Hit(_sigs, "BAM", v, Forensics.FileTime(BitConverter.ToInt64(d, 0)));
								if ((object)h != null)
									yield return h;
							}
						}
					}
				}
			}
		}

		private IEnumerable<Finding> NamesOnly(string source, RegistryKey hive, string path, bool trim = false)
		{
			using (RegistryKey i = hive.OpenSubKey(path))
			{
				foreach (string v2 in (((i != null) ? i.GetValueNames() : null) ?? Array.Empty<string>()).Select((string v) => (!trim) ? v : v.Replace(".FriendlyAppName", "").Replace(".ApplicationCompany", "")).Distinct())
				{
					Finding h = Forensics.Hit(_sigs, source, v2, null);
					if ((object)h != null)
						yield return h;
				}
			}
		}
	}
	public sealed class RecentFilesModule : IScanModule
	{
		private Signatures _sigs;

		private string _dir;

		public string Name
		{
			get
			{
				return "Recent files / LNK";
			}
		}

		public RecentFilesModule(Signatures sigs, string dir = null)
		{
			_sigs = sigs;
			_dir = dir;
		}

		public IEnumerable<Finding> Run(ScanContext ctx)
		{
			if (_dir == null)
				_dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Microsoft\\Windows\\Recent");
			foreach (string f in Forensics.SafeFiles(_dir, "*.lnk"))
			{
				Finding h = Forensics.JarOrHit(_sigs, "Recent file (LNK)", Path.GetFileNameWithoutExtension(f), File.GetLastWriteTime(f));
				if ((object)h != null)
				{
					Finding finding = Compat.Copy(h);
					finding.Evidence = f;
					yield return finding;
				}
			}
		}
	}
	public sealed class UsbModule : IScanModule
	{
		private Signatures _sigs;

		private static readonly System.IO.EnumerationOptions Rec = new System.IO.EnumerationOptions
		{
			RecurseSubdirectories = true,
			MaxRecursionDepth = 4,
			IgnoreInaccessible = true,
			AttributesToSkip = FileAttributes.ReparsePoint
		};

		public string Name
		{
			get
			{
				return "USB devices";
			}
		}

		public UsbModule(Signatures sigs)
		{
			_sigs = sigs;
		}

		public IEnumerable<Finding> Run(ScanContext ctx)
		{
			foreach (DriveInfo d2 in DriveInfo.GetDrives().Where((DriveInfo d) => d.DriveType == DriveType.Removable && d.IsReady))
			{
				foreach (string f in Forensics.SafeFiles(d2.RootDirectory.FullName, "*.jar").Concat(JarsDeep(d2.RootDirectory.FullName)).Distinct())
				{
					Finding h = Forensics.JarOrHit(_sigs, "Removable drive " + d2.Name, f, File.GetLastWriteTime(f));
					if ((object)h != null)
						yield return h;
				}
			}
			RegistryKey i = null;
			try
			{
				i = Registry.LocalMachine.OpenSubKey("SYSTEM\\CurrentControlSet\\Enum\\USBSTOR");
			}
			catch
			{
			}
			if (i == null)
			{
				yield return Forensics.Skipped("USB history", "key missing or access denied");
				yield break;
			}
			using (i)
			{
				string[] subKeyNames = i.GetSubKeyNames();
				foreach (string dev in subKeyNames)
				{
					yield return new Finding("Windows forensics", Severity.Info, "USB storage device seen", dev);
				}
			}
		}

		private static IEnumerable<string> JarsDeep(string root)
		{
			try
			{
				return Directory.EnumerateFiles(root, "*.jar", Rec).ToList();
			}
			catch
			{
				return Array.Empty<string>();
			}
		}
	}
	public sealed class RecycleBinModule : IScanModule
	{
		private Signatures _sigs;

		private IEnumerable<string> _roots;

		public string Name
		{
			get
			{
				return "Recycle Bin";
			}
		}

		public RecycleBinModule(Signatures sigs, IEnumerable<string> roots = null)
		{
			_sigs = sigs;
			_roots = roots;
		}

		public IEnumerable<Finding> Run(ScanContext ctx)
		{
			if (_roots == null)
				_roots = DriveInfo.GetDrives().Where((DriveInfo d) => d.DriveType == DriveType.Fixed && d.IsReady).Select((DriveInfo d) => Path.Combine(d.RootDirectory.FullName, "$Recycle.Bin"));
			foreach (string root in _roots)
			{
				IEnumerable<string> sids;
				try
				{
					sids = Directory.EnumerateDirectories(root).ToList();
				}
				catch
				{
					continue;
				}
				foreach (string sid in sids)
				{
					foreach (string item in Forensics.SafeFiles(sid, "$I*"))
					{
						ValueTuple<string, DateTimeOffset?>? valueTuple = Parse(item);
						if (valueTuple.HasValue)
						{
							ValueTuple<string, DateTimeOffset?> e = valueTuple.GetValueOrDefault();
							Finding h = Forensics.JarOrHit(_sigs, "Recycle Bin", e.Item1, e.Item2);
							if ((object)h != null)
							{
								Finding finding = Compat.Copy(h);
								finding.Title = h.Title.Replace("Trace of", "Deleted file:");
								finding.Evidence = string.Format("{0} \u2014 deleted {1:yyyy-MM-dd HH:mm}", e.Item1, e.Item2);
								yield return finding;
							}
						}
					}
				}
			}
		}

		[return: TupleElementNames(new string[] { "Path", "Deleted" })]
		public static ValueTuple<string, DateTimeOffset?>? Parse(string file)
		{
			try
			{
				byte[] b = File.ReadAllBytes(file);
				if (b.Length < 28)
					return null;
				return new ValueTuple<string, DateTimeOffset?>(((BitConverter.ToInt64(b, 0) == 2) ? Encoding.Unicode.GetString(b, 28, Math.Min(b.Length - 28, Math.Max(0, BitConverter.ToInt32(b, 24)) * 2)) : Encoding.Unicode.GetString(b, 24, b.Length - 24)).TrimEnd(default(char)), Forensics.FileTime(BitConverter.ToInt64(b, 16)));
			}
			catch
			{
				return null;
			}
		}
	}
	public static class LauncherDiscovery
	{
		private static readonly string[] MarkerDirs = new string[8] { "mods", "versions", "saves", "logs", "resourcepacks", "config", "shaderpacks", "screenshots" };

		private static readonly string[] MarkerFiles = new string[5] { "options.txt", "servers.dat", "launcher_profiles.json", "usercache.json", "realms_persistent.json" };

		private static readonly string[] StrongFiles = new string[3] { "options.txt", "servers.dat", "launcher_profiles.json" };

		private static readonly string[] GameDirsMarkers = new string[6] { "mods", "saves", "versions", "resourcepacks", "shaderpacks", "screenshots" };

		private static readonly HashSet<string> Skip = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
		{
			"Windows", "$Recycle.Bin", "System Volume Information", "node_modules", ".git", "Program Files", "Program Files (x86)", "ProgramData", "WinSxS", "Cache",
			"Code Cache", "GPUCache", "Temp", "Packages", "site-packages", ".gradle", ".nuget", ".cargo", ".rustup", ".npm",
			"Google", "Mozilla", "Microsoft", "Steam"
		};

		[TupleElementNames(new string[] { "Key", "Name" })]
		private static readonly ValueTuple<string, string>[] Launchers = new ValueTuple<string, string>[18]
		{
			new ValueTuple<string, string>("prismlauncher", "Prism Launcher"),
			new ValueTuple<string, string>("multimc", "MultiMC"),
			new ValueTuple<string, string>("polymc", "PolyMC"),
			new ValueTuple<string, string>("lunarclient", "Lunar Client"),
			new ValueTuple<string, string>("badlion", "Badlion Client"),
			new ValueTuple<string, string>("feather", "Feather Client"),
			new ValueTuple<string, string>("curseforge", "CurseForge"),
			new ValueTuple<string, string>("modrinthapp", "Modrinth App"),
			new ValueTuple<string, string>("com.modrinth", "Modrinth App"),
			new ValueTuple<string, string>("atlauncher", "ATLauncher"),
			new ValueTuple<string, string>("tlauncher", "TLauncher"),
			new ValueTuple<string, string>("gdlauncher", "GDLauncher"),
			new ValueTuple<string, string>("sklauncher", "SKLauncher"),
			new ValueTuple<string, string>("technic", "Technic"),
			new ValueTuple<string, string>("ftb", "FTB"),
			new ValueTuple<string, string>("labymod", "LabyMod"),
			new ValueTuple<string, string>("salwyrr", "Salwyrr"),
			new ValueTuple<string, string>("\\.minecraft", "Vanilla launcher")
		};

		public static IReadOnlyList<GameDir> Discover(IEnumerable<ValueTuple<string, int>> roots)
		{
			ConcurrentDictionary<string, GameDir> found = new ConcurrentDictionary<string, GameDir>(StringComparer.OrdinalIgnoreCase);
			Parallel.ForEach(roots.Where((ValueTuple<string, int> r) => Directory.Exists(r.Item1)).SelectMany((ValueTuple<string, int> r) => TopLevel(r.Item1, r.Item2, found)).ToList(), (ValueTuple<string, int> w) =>
			{
				Walk(w.Item1, w.Item2, found);
			});
			return found.Values.OrderBy((GameDir g) => g.Path, StringComparer.OrdinalIgnoreCase).ToList();
		}

		public static IReadOnlyList<GameDir> DiscoverDefault()
		{
			List<ValueTuple<string, int>> roots = new List<ValueTuple<string, int>>();
			string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
			roots.Add(new ValueTuple<string, int>(profile, 8));
			foreach (DriveInfo d2 in DriveInfo.GetDrives().Where((DriveInfo d) => d.DriveType == DriveType.Fixed && d.IsReady))
			{
				roots.Add(new ValueTuple<string, int>(d2.RootDirectory.FullName, 3));
			}
			return Discover(roots);
		}

		[return: TupleElementNames(new string[] { "Dir", "Depth" })]
		private static IEnumerable<ValueTuple<string, int>> TopLevel(string root, int depth, ConcurrentDictionary<string, GameDir> found)
		{
			if (IsGameDir(root))
			{
				Walk(root, depth, found);
				return Array.Empty<ValueTuple<string, int>>();
			}
			try
			{
				return Directory.EnumerateDirectories(root, "*", new System.IO.EnumerationOptions
				{
					IgnoreInaccessible = true,
					AttributesToSkip = FileAttributes.ReparsePoint
				}).Where((string s) => !Skip.Contains(Path.GetFileName(s))).Select((string s) => new ValueTuple<string, int>(s, depth - 1))
					.ToList();
			}
			catch
			{
				return Array.Empty<ValueTuple<string, int>>();
			}
		}

		private static void Walk(string dir, int depth, ConcurrentDictionary<string, GameDir> found)
		{
			if (IsGameDir(dir))
			{
				string key = Path.GetFullPath(dir).TrimEnd('\\');
				found.TryAdd(key, new GameDir(key, Label(key)));
			}
			else
			{
				if (depth <= 0)
					return;
				IEnumerable<string> subs;
				try
				{
					subs = Directory.EnumerateDirectories(dir, "*", new System.IO.EnumerationOptions
					{
						IgnoreInaccessible = true,
						AttributesToSkip = FileAttributes.ReparsePoint
					}).ToList();
				}
				catch
				{
					return;
				}
				foreach (string s in subs)
				{
					if (!Skip.Contains(Path.GetFileName(s)))
						Walk(s, depth - 1, found);
				}
			}
		}

		private static bool IsGameDir(string dir)
		{
			if (StrongFiles.Any((string f) => File.Exists(Path.Combine(dir, f))) || File.Exists(Path.Combine(dir, "logs", "latest.log")))
				return true;
			return GameDirsMarkers.Count((string d) => Directory.Exists(Path.Combine(dir, d))) >= 3;
		}

		private static string Label(string path)
		{
			string p = path.ToLowerInvariant();
			ValueTuple<string, string>[] launchers = Launchers;
			for (int i = 0; i < launchers.Length; i++)
			{
				ValueTuple<string, string> valueTuple = launchers[i];
				string key = valueTuple.Item1;
				string name = valueTuple.Item2;
				if (p.Contains(key.Replace("\\\\", "\\")))
					return name;
			}
			return "Unknown (detected by structure)";
		}
	}
	public sealed class LiveMonitor : IDisposable
	{
		public const string ModuleName = "Surveillance live";

		private static readonly string[] Ext = new string[8] { ".jar", ".exe", ".dll", ".zip", ".rar", ".7z", ".bat", ".disabled" };

		private static readonly string[] UserFolders = new string[3] { "\\Desktop\\", "\\Downloads\\", "\\AppData\\Local\\Temp\\" };

		private readonly Signatures sigs;

		private readonly IReadOnlyList<GameDir> dirs;

		private readonly TimeSpan tick;

		private readonly TimeSpan memEvery;

		private readonly CancellationTokenSource cts = new CancellationTokenSource();

		private readonly List<FileSystemWatcher> watchers = new List<FileSystemWatcher>();

		private readonly HashSet<int> pids = new HashSet<int>();

		private readonly Dictionary<int, HashSet<string>> dlls = new Dictionary<int, HashSet<string>>();

		private readonly HashSet<string> seen = new HashSet<string>();

		private readonly Dictionary<string, SigEntry> patterns;

		private Task loop;

		private ManagementEventWatcher wmi;

		public event Action<Finding> Detected;

		public LiveMonitor(Signatures sigs, IReadOnlyList<GameDir> dirs, TimeSpan? tick = null, TimeSpan? memEvery = null)
		{
			this.sigs = sigs;
			this.dirs = dirs;
			this.tick = tick ?? TimeSpan.FromSeconds(2.0);
			this.memEvery = memEvery ?? TimeSpan.FromSeconds(30.0);
			patterns = sigs.Entries.SelectMany((SigEntry e) => (e.Packages ?? Array.Empty<string>()).Select((string p) => new ValueTuple<string, SigEntry>(p, e))).GroupBy((ValueTuple<string, SigEntry> x) => x.Item1).ToDictionary((IGrouping<string, ValueTuple<string, SigEntry>> g) => g.Key, (IGrouping<string, ValueTuple<string, SigEntry>> g) => g.First().Item2);
		}

		private void Raise(Severity s, string title, string evidence, string dedupe = null)
		{
			if (dedupe != null)
			{
				lock (seen)
				{
					if (!seen.Add(dedupe))
						return;
				}
			}
			try
			{
				Action<Finding> detected = this.Detected;
				if (detected != null)
					detected(new Finding("Surveillance live", s, title, evidence, DateTimeOffset.Now, "live"));
			}
			catch
			{
			}
		}

		public void Start(IEnumerable<string> watchDirs, IEnumerable<string> jarOnlyDirs = null)
		{
			Process[] processes = Process.GetProcesses();
			foreach (Process p in processes)
			{
				pids.Add(p.Id);
				p.Dispose();
			}
			HashSet<string> jarOnly = (jarOnlyDirs ?? Array.Empty<string>()).Where(Directory.Exists).ToHashSet(StringComparer.OrdinalIgnoreCase);
			foreach (string r in dirs.SelectMany((GameDir g) => new string[2]
			{
				Path.Combine(g.Path, "mods"),
				Path.Combine(g.Path, "versions")
			}).Concat(watchDirs).Where(Directory.Exists)
				.Concat(jarOnly)
				.Distinct(StringComparer.OrdinalIgnoreCase))
			{
				bool onlyJar = jarOnly.Contains(r);
				try
				{
					FileSystemWatcher w = new FileSystemWatcher(r)
					{
						IncludeSubdirectories = true,
						NotifyFilter = (NotifyFilters.FileName | NotifyFilters.DirectoryName),
						InternalBufferSize = 65536
					};
					w.Created += delegate(object _, FileSystemEventArgs e)
					{
						OnFile("Fichier apparu", e.FullPath, Severity.Low, null, onlyJar);
					};
					w.Deleted += delegate(object _, FileSystemEventArgs e)
					{
						OnFile("Fichier supprim\u00e9", e.FullPath, Severity.Medium, null, onlyJar);
					};
					w.Renamed += delegate(object _, RenamedEventArgs e)
					{
						OnFile("Fichier renomm\u00e9", e.OldFullPath + "  \u2192  " + e.FullPath, Severity.Medium, e.FullPath, onlyJar);
					};
					w.EnableRaisingEvents = true;
					watchers.Add(w);
				}
				catch
				{
				}
			}
			StartWmi();
			loop = Task.Run((Func<Task>)Loop);
		}

		private void StartWmi()
		{
			try
			{
				wmi = new ManagementEventWatcher(new WqlEventQuery("__InstanceCreationEvent", TimeSpan.FromSeconds(1.0), "TargetInstance ISA 'Win32_Process'"));
				wmi.EventArrived += delegate(object _, EventArrivedEventArgs e)
				{
					try
					{
						ManagementBaseObject managementBaseObject = (ManagementBaseObject)e.NewEvent["TargetInstance"];
						OnProcess((int)(uint)managementBaseObject["ProcessId"], Path.GetFileNameWithoutExtension((string)managementBaseObject["Name"]), managementBaseObject["ExecutablePath"] as string, (managementBaseObject["CommandLine"] as string) ?? "");
					}
					catch
					{
					}
				};
				wmi.Start();
			}
			catch
			{
				ManagementEventWatcher managementEventWatcher = wmi;
				if (managementEventWatcher != null)
					managementEventWatcher.Dispose();
				wmi = null;
			}
		}

		private void OnFile(string what, string shown, Severity baseSev, string path = null, bool onlyJar = false)
		{
			if (path == null)
				path = shown;
			if (!((!onlyJar) ? Ext : new string[1] { ".jar" }).Any((string x) => path.EndsWith(x, StringComparison.OrdinalIgnoreCase)) || ModrinthApp.Owns(path))
				return;
			ValueTuple<SigEntry, Severity, string>? sig = sigs.MatchName(Path.GetFileNameWithoutExtension(path), false);
			Severity s2;
			if (sig.HasValue)
			{
				ValueTuple<SigEntry, Severity, string> s = sig.GetValueOrDefault();
				if (s.Item2 > baseSev)
				{
					s2 = s.Item2;
					goto IL_0094;
				}
			}
			s2 = baseSev;
			goto IL_0094;
			IL_0094:
			Raise(s2, what + " pendant la surveillance" + ((!sig.HasValue) ? "" : (" (" + sig.GetValueOrDefault().Item1.Name + ")")), shown);
		}

		private async Task Loop()
		{
			DateTime lastMem = DateTime.UtcNow;
			while (!cts.IsCancellationRequested)
			{
				try
				{
					Tick();
					if (DateTime.UtcNow - lastMem > memEvery)
					{
						lastMem = DateTime.UtcNow;
						MemoryPass();
					}
				}
				catch (Exception e)
				{
					Raise(Severity.Info, "Erreur de surveillance", e.Message);
				}
				try
				{
					await Task.Delay(tick, cts.Token);
				}
				catch (OperationCanceledException)
				{
					break;
				}
			}
		}

		private void Tick()
		{
			Process[] procs = Process.GetProcesses();
			try
			{
				HashSet<int> now = procs.Select((Process p) => p.Id).ToHashSet();
				Process[] array = procs;
				foreach (Process p2 in array)
				{
					if (pids.Add(p2.Id))
						NewProcess(p2);
					if (IsJava(p2.ProcessName))
					{
						JavaDlls(p2);
						JavaThreads(p2.Id);
					}
				}
				pids.RemoveWhere((int id) => !now.Contains(id));
				foreach (int i in dlls.Keys.Where((int k) => !now.Contains(k)).ToList())
				{
					dlls.Remove(i);
				}
			}
			finally
			{
				Process[] array = procs;
				for (int j = 0; j < array.Length; j++)
				{
					array[j].Dispose();
				}
			}
		}

		private static bool IsJava(string n)
		{
			if (!n.Equals("java", StringComparison.OrdinalIgnoreCase))
				return n.Equals("javaw", StringComparison.OrdinalIgnoreCase);
			return true;
		}

		private void NewProcess(Process p)
		{
			string path = null;
			try
			{
				ProcessModule mainModule = p.MainModule;
				path = ((mainModule != null) ? mainModule.FileName : null);
			}
			catch
			{
			}
			OnProcess(p.Id, p.ProcessName, path, IsJava(p.ProcessName) ? (ProcessInfo.CommandLine(p.Id) ?? "") : "");
		}

		private void OnProcess(int pid, string name, string path, string cmd)
		{
			foreach (var item in ProcessRules.Generic(name, path, sigs))
			{
				Severity sev2 = item.Item1;
				string title2 = item.Item2;
				string ev2 = item.Item3;
				Raise(sev2, "Nouveau processus : " + title2, string.Format("PID {0} {1}", pid, ev2), string.Format("proc|{0}|{1}", pid, title2));
			}
			if (!IsJava(name))
				return;
			Raise(Severity.Info, "Java d\u00e9marr\u00e9", string.Format("PID {0} {1} {2}", pid, path, cmd), string.Format("java|{0}", pid));
			foreach (var item2 in ProcessRules.JavaRules(cmd, sigs))
			{
				Severity sev = item2.Item1;
				string title = item2.Item2;
				string ev = item2.Item3;
				Raise(sev, title, string.Format("PID {0}: {1}", pid, ev), string.Format("jr|{0}|{1}|{2}", pid, title, ev));
			}
		}

		private void JavaThreads(int pid)
		{
			foreach (MemoryScanner.SuspiciousThread t in MemoryScanner.SuspiciousThreads(pid))
			{
				Raise(Severity.Medium, "Thread d\u00e9marr\u00e9 hors de tout module dans le jeu (code inject\u00e9 probable)", string.Format("PID {0}: thread {1} \u00e0 0x{2:X} dans {3}", pid, t.Tid, t.Start, t.Region), string.Format("thr|{0}|{1}", pid, t.Tid));
			}
		}

		private void JavaDlls(Process p)
		{
			List<ProcessModule> mods;
			try
			{
				mods = p.Modules.Cast<ProcessModule>().ToList();
			}
			catch
			{
				return;
			}
			string exe = null;
			try
			{
				ProcessModule mainModule = p.MainModule;
				exe = ((mainModule != null) ? mainModule.FileName : null);
			}
			catch
			{
			}
			HashSet<string> i;
			HashSet<string> hashSet3;
			if (!dlls.TryGetValue(p.Id, out i))
			{
				HashSet<string> hashSet2 = (dlls[p.Id] = new HashSet<string>());
				hashSet3 = hashSet2;
			}
			else
				hashSet3 = i;
			HashSet<string> known = hashSet3;
			List<string> trusted = ModuleCheck.TrustedDirs(exe, dirs);
			foreach (ProcessModule item in mods)
			{
				string path = item.FileName.Replace("\\\\?\\", "");
				if (known.Add(path))
				{
					ValueTuple<Severity, string>? valueTuple = ModuleCheck.Classify(path, File.Exists(path), sigs, trusted, Authenticode.Signer);
					if (valueTuple.HasValue)
					{
						ValueTuple<Severity, string> valueOrDefault = valueTuple.GetValueOrDefault();
						Severity sev = valueOrDefault.Item1;
						string why = valueOrDefault.Item2;
						Raise(sev, "DLL charg\u00e9e dans Java : " + Path.GetFileName(path), string.Format("PID {0}: {1} \u2014 {2}", p.Id, path, why), string.Format("dll|{0}|{1}", p.Id, path));
					}
				}
			}
		}

		private void MemoryPass()
		{
			Process[] processes = Process.GetProcesses();
			foreach (Process p in processes)
			{
				try
				{
					if (!IsJava(p.ProcessName))
						continue;
					MemoryScanner.Result r = MemoryScanner.Scan(p.Id, patterns.Keys, TimeSpan.FromSeconds(60.0));
					if (r.Error != null)
						continue;
					foreach (KeyValuePair<string, ulong> hit in r.Hits)
					{
						string k;
						ulong v;
						hit.Deconstruct(out k, out v);
						string pat = k;
						ulong addr2 = v;
						Raise(patterns[pat].Severity, patterns[pat].Name + " d\u00e9tect\u00e9 en m\u00e9moire", string.Format("PID {0}: \"{1}\" \u00e0 0x{2:X}", p.Id, pat, addr2), string.Format("mem|{0}|{1}", p.Id, pat));
					}
					foreach (var mappedPe in r.MappedPes)
					{
						ulong addr = mappedPe.Item1;
						ulong size = mappedPe.Item2;
						Raise(Severity.Medium, "Image PE mapp\u00e9e \u00e0 la main dans le jeu (injection probable)", string.Format("PID {0}: 0x{1:X}, {2} Ko", p.Id, addr, size / 1024), string.Format("pe|{0}|{1}", p.Id, addr));
					}
				}
				finally
				{
					p.Dispose();
				}
			}
		}

		public void Dispose()
		{
			cts.Cancel();
			try
			{
				ManagementEventWatcher managementEventWatcher = wmi;
				if (managementEventWatcher != null)
					managementEventWatcher.Stop();
				ManagementEventWatcher managementEventWatcher2 = wmi;
				if (managementEventWatcher2 != null)
					managementEventWatcher2.Dispose();
			}
			catch
			{
			}
			foreach (FileSystemWatcher watcher in watchers)
			{
				watcher.Dispose();
			}
			try
			{
				Task task = loop;
				if (task != null)
					task.Wait(3000);
			}
			catch
			{
			}
			cts.Dispose();
		}
	}
	public static class MemoryScanner
	{
		private struct Mbi
		{
			public ulong BaseAddress;

			public ulong AllocationBase;

			public uint AllocationProtect;

			public ushort PartitionId;

			public ushort Pad;

			public ulong RegionSize;

			public uint State;

			public uint Protect;

			public uint Type;

			public uint Pad2;
		}

		public sealed class SuspiciousThread
		{
			public int Tid { get; set/*init*/; }

			public ulong Start { get; set/*init*/; }

			public string Region { get; set/*init*/; }

			public SuspiciousThread(int Tid, ulong Start, string Region)
			{
				this.Tid = Tid;
				this.Start = Start;
				this.Region = Region;
			}

			private SuspiciousThread(SuspiciousThread original)
			{
				Tid = original.Tid;
				Start = original.Start;
				Region = original.Region;
			}

		}

		public sealed class Result
		{
			public Dictionary<string, ulong> Hits { get; set/*init*/; }

			[TupleElementNames(new string[] { "Addr", "Size" })]
			public List<ValueTuple<ulong, ulong>> MappedPes
			{
				[return: TupleElementNames(new string[] { "Addr", "Size" })]
				get;
				[param: TupleElementNames(new string[] { "Addr", "Size" })]
				set/*init*/;
			}

			public long Bytes { get; set/*init*/; }

			public bool Truncated { get; set/*init*/; }

			public string Error
			{
				get;
				set/*init*/;
			}

			public Result(Dictionary<string, ulong> Hits, List<ValueTuple<ulong, ulong>> MappedPes, long Bytes, bool Truncated, string Error)
			{
				this.Hits = Hits;
				this.MappedPes = MappedPes;
				this.Bytes = Bytes;
				this.Truncated = Truncated;
				this.Error = Error;
			}

			private Result(Result original)
			{
				Hits = original.Hits;
				MappedPes = original.MappedPes;
				Bytes = original.Bytes;
				Truncated = original.Truncated;
				Error = original.Error;
			}

		}

		private const uint AccessReadOnly = 1040u;

		private const uint MemCommit = 4096u;

		private const uint TypeImage = 16777216u;

		private const uint TypePrivate = 131072u;

		private const uint NoAccess = 1u;

		private const uint Guard = 256u;

		private const long MaxBytes = 6442450944L;

		[DllImport("kernel32.dll", SetLastError = true)]
		private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);

		[DllImport("kernel32.dll")]
		private static extern UIntPtr VirtualQueryEx(SafeProcessHandle h, ulong addr, out Mbi mbi, UIntPtr len);

		[DllImport("kernel32.dll", SetLastError = true)]
		private static extern bool ReadProcessMemory(SafeProcessHandle h, ulong addr, byte[] buf, UIntPtr size, out UIntPtr read);

		[DllImport("kernel32.dll", SetLastError = true)]
		private static extern IntPtr OpenThread(uint access, bool inherit, int tid);

		[DllImport("kernel32.dll")]
		private static extern bool CloseHandle(IntPtr h);

		[DllImport("ntdll.dll")]
		private static extern int NtQueryInformationThread(IntPtr h, int cls, out ulong value, int size, out int ret);

		public static List<SuspiciousThread> SuspiciousThreads(int pid)
		{
			List<SuspiciousThread> found = new List<SuspiciousThread>();
			try
			{
				using (Process proc = Process.GetProcessById(pid))
				{
					List<ValueTuple<ulong, ulong>> ranges = proc.Modules.Cast<ProcessModule>().Select((ProcessModule m) => new ValueTuple<ulong, ulong>((ulong)m.BaseAddress.ToInt64(), (ulong)(m.BaseAddress.ToInt64() + m.ModuleMemorySize))).ToList();
					using (SafeProcessHandle h = OpenProcess(1040u, false, pid))
					{
						if (h.IsInvalid)
							return found;
						foreach (ProcessThread t in proc.Threads)
						{
							IntPtr th = OpenThread(64u, false, t.Id);
							if (th == IntPtr.Zero)
								continue;
							try
							{
								ulong start;
								int ret;
								Mbi i;
								if (NtQueryInformationThread(th, 9, out start, 8, out ret) == 0 && start != 0L && !ranges.Any((ValueTuple<ulong, ulong> r) => start >= r.Item1 && start < r.Item2) && VirtualQueryEx(h, start, out i, (UIntPtr)Marshal.SizeOf<Mbi>()) != UIntPtr.Zero && i.State == 4096 && i.Type != 16777216)
									found.Add(new SuspiciousThread(t.Id, start, string.Format("{0} memory (protection 0x{1:X})", (i.Type == 131072) ? "private" : "mapped", i.Protect)));
							}
							finally
							{
								CloseHandle(th);
							}
						}
					}
				}
			}
			catch
			{
			}
			return found;
		}

		public static bool LooksLikePe(ReadOnlySpan<byte> h)
		{
			if (h.Length < 68 || h[0] != 77 || h[1] != 90)
				return false;
			int pe = StaticCompat.ToInt32(h.Slice(60, h.Length - 60));
			if (pe >= 64 && pe <= h.Length - 4 && h[pe] == 80 && h[pe + 1] == 69 && h[pe + 2] == 0)
				return h[pe + 3] == 0;
			return false;
		}

		public unsafe static Result Scan(int pid, IReadOnlyCollection<string> patterns, TimeSpan budget)
		{
			Dictionary<string, ulong> hits = new Dictionary<string, ulong>();
			List<ValueTuple<ulong, ulong>> pes = new List<ValueTuple<ulong, ulong>>();
			using (SafeProcessHandle h = OpenProcess(1040u, false, pid))
			{
				if (h.IsInvalid)
					return new Result(hits, pes, 0L, false, string.Format("cannot open process {0} (run as administrator)", pid));
				List<ValueTuple<string, byte[]>> remaining = patterns.Where((string p) => p.Length > 0).Select((string p) => new ValueTuple<string, byte[]>(p, Encoding.UTF8.GetBytes(p))).ToList();
				int overlap = ((remaining.Count != 0) ? (remaining.Max((ValueTuple<string, byte[]> x) => x.Item2.Length) - 1) : 0);
				byte[] buf = new byte[4194304];
				byte[] hdr = new byte[1024];
				Stopwatch sw = Stopwatch.StartNew();
				long bytes = 0L;
				ulong addr = 0uL;
				bool truncated = false;
				Mbi k;
				while (VirtualQueryEx(h, addr, out k, (UIntPtr)Marshal.SizeOf<Mbi>()) != UIntPtr.Zero)
				{
					ulong next = k.BaseAddress + k.RegionSize;
					if (next <= addr)
						break;
					if (k.State == 4096 && k.Protect != 0 && (k.Protect & 0x101) == 0 && k.Type != 16777216)
					{
						UIntPtr hr;
						if (k.Type == 131072 && k.BaseAddress == k.AllocationBase && ReadProcessMemory(h, k.BaseAddress, hdr, (UIntPtr)hdr.Length, out hr) && LooksLikePe(hdr.AsSpan(0, (int)(ulong)hr)))
							pes.Add(new ValueTuple<ulong, ulong>(k.BaseAddress, k.RegionSize));
						UIntPtr rd;
						for (ulong off = 0uL; off < k.RegionSize; off += (ulong)(((ulong)((long)off + (long)(ulong)rd) < k.RegionSize) ? ((long)Math.Max(1uL, (ulong)((long)(ulong)rd - overlap))) : ((long)(ulong)rd)))
						{
							if (remaining.Count <= 0)
								break;
							int len = (int)Math.Min(4194304uL, k.RegionSize - off);
							if (!ReadProcessMemory(h, k.BaseAddress + off, buf, (UIntPtr)len, out rd) || rd == (UIntPtr)(void*)null)
								break;
							int l = (int)(ulong)rd;
							int[] at = new int[remaining.Count];
							Parallel.For(0, remaining.Count, delegate(int i)
							{
								at[i] = buf.AsSpan(0, l).IndexOf(remaining[i].Item2);
							});
							for (int j = remaining.Count - 1; j >= 0; j--)
							{
								if (at[j] >= 0)
								{
									hits[remaining[j].Item1] = k.BaseAddress + off + (ulong)at[j];
									remaining.RemoveAt(j);
								}
							}
							bytes += (long)(ulong)rd;
						}
					}
					addr = next;
					if (sw.Elapsed > budget || bytes > 6442450944L)
					{
						truncated = true;
						break;
					}
				}
				return new Result(hits, pes, bytes, truncated, null);
			}
		}
	}
	public sealed class ModsInventoryModule : IScanModule
	{
		[StructLayout(LayoutKind.Auto)]
		private struct Closure11_0
		{
			public ZipArchive z;
		}

		private Func<IEnumerable<Finding>> _serverFindings;

		private static readonly System.IO.EnumerationOptions Rec = new System.IO.EnumerationOptions
		{
			RecurseSubdirectories = true,
			MaxRecursionDepth = 3,
			IgnoreInaccessible = true,
			AttributesToSkip = FileAttributes.ReparsePoint
		};

		private static readonly Regex CheatWords = new Regex("(?<!anti[ -]?)\\b(cheat(s|ing)?|hack(s|ed|ing)?|dup(e|es|ing)|kill ?aura|auto ?clicker|aim ?(bot|assist)|trigger ?bot|x-?ray|bypass(es)?|ghost client|reach hack|packet (toolkit|manipulation)|crystal ?aura|scaffold|flight hack)\\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

		public string Name
		{
			get
			{
				return "Mods of every instance";
			}
		}

		public ModsInventoryModule(Func<IEnumerable<Finding>> serverFindings)
		{
			_serverFindings = serverFindings;
		}

		private static string Grab(string text, string pattern)
		{
			Match i = System.Text.RegularExpressions.Regex.Match(text, pattern);
			if (i == null || !i.Success)
				return null;
			return i.Groups[1].Value;
		}

		private static string Description(string jar)
		{
			try
			{
				using (ZipArchive z = ZipFile.OpenRead(jar))
				{
					string[] array = new string[4] { "fabric.mod.json", "quilt.mod.json", "META-INF/neoforge.mods.toml", "META-INF/mods.toml" };
					foreach (string i in array)
					{
						ZipArchiveEntry e = z.GetEntry(i);
						if (e != null)
						{
							using (StreamReader r = new StreamReader(e.Open()))
							{
								string t = r.ReadToEnd();
								return Grab(t, "\"description\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"") ?? Grab(t, "description\\s*=\\s*(?:\"\"\"|\")([\\s\\S]*?)(?:\"\"\"|\")");
							}
						}
					}
				}
			}
			catch
			{
			}
			return null;
		}

		private static bool IsZip(string f)
		{
			try
			{
				using (Stream fs = File.OpenRead(f))
					return fs.ReadByte() == 80 && fs.ReadByte() == 75;
			}
			catch
			{
				return false;
			}
		}

		public IEnumerable<Finding> Run(ScanContext ctx)
		{
			List<string> joined = _serverFindings().Where(delegate(Finding f)
			{
				string kind = f.Kind;
				return (kind == "connection" || kind == "server-list") ? true : false;
			}).Select((Finding f) => f.Evidence).ToList();
			foreach (GameDir g in ctx.GameDirs)
			{
				string tag = (joined.Any((string e) => e.StartsWith(g.Path + "\\", StringComparison.OrdinalIgnoreCase)) ? " [joined elysiasmp]" : "");
				string dir = Path.Combine(g.Path, "mods");
				List<string> files = new List<string>();
				try
				{
					if (Directory.Exists(dir))
						files = Directory.EnumerateFiles(dir, "*", Rec).Where((string f) => f.Contains(".jar", StringComparison.OrdinalIgnoreCase) || (IsZip(f) && Meta(f).Item1 != null)).ToList();
				}
				catch
				{
				}
				yield return new Finding(Name, Severity.Info, string.Format("{0}: {1} mod(s) in this instance{2}", g.Launcher, files.Count, tag), g.Path);
				foreach (string f2 in files.OrderBy((string f) => f, StringComparer.OrdinalIgnoreCase))
				{
					ValueTuple<string, string, string, string> valueTuple = Meta(f2);
					string loader = valueTuple.Item1;
					string id = valueTuple.Item2;
					string name = valueTuple.Item3;
					string version = valueTuple.Item4;
					string disabled = (f2.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) ? "" : ((f2.EndsWith(".disabled") || f2.EndsWith(".off")) ? " [DISABLED]" : (" [DISGUISED as " + Path.GetExtension(f2) + "]")));
					string title = ((loader == null) ? ("Mod without metadata: " + Path.GetFileName(f2) + disabled) : ("Mod: " + (name ?? id) + " " + version + " [" + id + "] (" + loader + ")" + disabled));
					Severity sev = (disabled.StartsWith(" [DISGUISED") ? Severity.Medium : Severity.Info);
					string desc = Description(f2);
					if (desc != null)
					{
						Match w = CheatWords.Match(desc);
						if (w != null && w.Success)
							yield return new Finding(Name, Severity.Medium, "\u00c0 v\u00e9rifier : description du mod " + (name ?? id), f2 + " \u2014 \"" + ((desc.Length > 160) ? (desc.Substring(0, 160) + "\u2026") : desc) + "\" (matched \"" + w.Value + "\")", File.GetLastWriteTime(f2), "mod");
					}
					yield return new Finding(Name, sev, title, f2 + " \u2014 " + SignaturesModule.Size(f2) + " \u2014 sha256 " + SignaturesModule.Sha(f2) + tag, File.GetLastWriteTime(f2), "mod");
					foreach (string nested in Nested(f2))
					{
						yield return new Finding(Name, Severity.Info, "Mod bundled inside " + Path.GetFileName(f2) + ": " + nested, f2, null, "mod");
					}
				}
				List<string> present = files.Select((string f) => Path.GetFileNameWithoutExtension(f).ToLowerInvariant()).ToList();
				string[] array = new string[2] { "processedMods", "remappedJars" };
				foreach (string cache in array)
				{
					string cdir = Path.Combine(g.Path, ".fabric", cache);
					IEnumerable<string> cached;
					try
					{
						cached = (Directory.Exists(cdir) ? Directory.EnumerateFiles(cdir, "*", SearchOption.AllDirectories).ToList() : new List<string>());
					}
					catch
					{
						continue;
					}
					foreach (string c in cached)
					{
						string i = Path.GetFileNameWithoutExtension(c).ToLowerInvariant();
						string stem = (i.Contains('_') ? i.Substring(0, i.LastIndexOf('_')) : i);
						if (!present.Any((string p) => p.Contains(stem) || stem.Contains(p)))
							yield return new Finding(Name, Severity.Info, "Mod remembered by Fabric but no longer in mods/: " + Path.GetFileName(c), c + " \u2014 possibly a deleted mod (" + g.Launcher + ")", File.GetLastWriteTime(c), "mod");
					}
				}
			}
		}

		private static IEnumerable<string> Nested(string jar)
		{
			List<string> names = new List<string>();
			try
			{
				using (ZipArchive z = ZipFile.OpenRead(jar))
				{
					foreach (ZipArchiveEntry e in z.Entries)
					{
						if (e.FullName.StartsWith("META-INF/jars/", StringComparison.OrdinalIgnoreCase) && e.Name.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) && !e.Name.StartsWith("fabric-", StringComparison.OrdinalIgnoreCase))
							names.Add(e.Name);
					}
				}
			}
			catch
			{
			}
			return names;
		}

		[return: TupleElementNames(new string[] { "Loader", "Id", "Name", "Version" })]
		internal static ValueTuple<string, string, string, string> Meta(string jar)
		{
			try
			{
				Closure11_0 _c__DisplayClass11_ = default(Closure11_0);
				_c__DisplayClass11_.z = ZipFile.OpenRead(jar);
				try
				{
					string fab = Meta_Read_11_0("fabric.mod.json", ref _c__DisplayClass11_);
					if (fab != null)
						return new ValueTuple<string, string, string, string>("Fabric", Grab(fab, "\"id\"\\s*:\\s*\"([^\"]+)\""), Grab(fab, "\"name\"\\s*:\\s*\"([^\"]+)\""), Grab(fab, "\"version\"\\s*:\\s*\"([^\"]+)\""));
					string q = Meta_Read_11_0("quilt.mod.json", ref _c__DisplayClass11_);
					if (q != null)
						return new ValueTuple<string, string, string, string>("Quilt", Grab(q, "\"id\"\\s*:\\s*\"([^\"]+)\""), Grab(q, "\"name\"\\s*:\\s*\"([^\"]+)\""), Grab(q, "\"version\"\\s*:\\s*\"([^\"]+)\""));
					string toml = Meta_Read_11_0("META-INF/neoforge.mods.toml", ref _c__DisplayClass11_) ?? Meta_Read_11_0("META-INF/mods.toml", ref _c__DisplayClass11_);
					if (toml != null)
						return new ValueTuple<string, string, string, string>("Forge/NeoForge", Grab(toml, "modId\\s*=\\s*\"([^\"]+)\""), Grab(toml, "displayName\\s*=\\s*\"([^\"]+)\""), Grab(toml, "(?m)^\\s*version\\s*=\\s*\"([^\"]+)\""));
					string old = Meta_Read_11_0("mcmod.info", ref _c__DisplayClass11_);
					if (old != null)
						return new ValueTuple<string, string, string, string>("Forge (legacy)", Grab(old, "\"modid\"\\s*:\\s*\"([^\"]+)\""), Grab(old, "\"name\"\\s*:\\s*\"([^\"]+)\""), Grab(old, "\"version\"\\s*:\\s*\"([^\"]+)\""));
				}
				finally
				{
					if (_c__DisplayClass11_.z != null)
						((IDisposable)_c__DisplayClass11_.z).Dispose();
				}
			}
			catch
			{
			}
			return default(ValueTuple<string, string, string, string>);
		}

		private static string Meta_Read_11_0(string n, ref Closure11_0 P_1)
		{
			ZipArchiveEntry e = P_1.z.GetEntry(n);
			if (e == null)
				return null;
			using (StreamReader r = new StreamReader(e.Open()))
				return r.ReadToEnd();
		}
	}
	public sealed class ProcessesModule : IScanModule
	{
		private Signatures _sigs;

		public string Name
		{
			get
			{
				return "Running processes";
			}
		}

		public ProcessesModule(Signatures sigs)
		{
			_sigs = sigs;
		}

		public IEnumerable<Finding> Run(ScanContext ctx)
		{
			int total = 0;
			int unreadable = 0;
			Process[] processes = Process.GetProcesses();
			foreach (Process p in processes)
			{
				total++;
				string path = null;
				DateTimeOffset? started = null;
				try
				{
					ProcessModule mainModule = p.MainModule;
					path = ((mainModule != null) ? mainModule.FileName : null);
				}
				catch
				{
					unreadable++;
				}
				try
				{
					started = p.StartTime;
				}
				catch
				{
				}
				foreach (var item in ProcessRules.Generic(p.ProcessName, path, _sigs))
				{
					Severity sev = item.Item1;
					string title = item.Item2;
					string ev = item.Item3;
					yield return new Finding(Name, sev, title, string.Format("PID {0} {1}", p.Id, ev), started, "process");
				}
			}
			yield return new Finding(Name, Severity.Info, string.Format("{0} processes inspected", total), (unreadable == 0) ? "all readable" : string.Format("{0} not readable (run as administrator)", unreadable));
		}
	}
	public static class CmdLine
	{
		[return: TupleElementNames(new string[] { "Sev", "Why" })]
		public static IEnumerable<ValueTuple<Severity, string>> Flags(string cmd, Signatures sigs)
		{
			foreach (Match item in System.Text.RegularExpressions.Regex.Matches(cmd, "\"-javaagent:(?<p>[^\"]+)\"|-javaagent:(?:\"(?<p>[^\"]+)\"|(?<p>\\S+))"))
			{
				string path = item.Groups["p"].Value;
				string jar = Path.GetFileNameWithoutExtension(path.Split('=')[0]);
				if (!path.Contains('\\') || !ModrinthApp.Owns(path.Split('=')[0]))
				{
					ValueTuple<SigEntry, Severity, string>? valueTuple = sigs.MatchName(jar, false);
					ValueTuple<Severity, string> valueTuple2;
					if (valueTuple.HasValue)
					{
						ValueTuple<SigEntry, Severity, string> s = valueTuple.GetValueOrDefault();
						valueTuple2 = new ValueTuple<Severity, string>(s.Item2, "-javaagent " + path + ": " + s.Item1.Name);
					}
					else
						valueTuple2 = new ValueTuple<Severity, string>(Severity.Low, "-javaagent " + path);
					yield return valueTuple2;
				}
			}
			foreach (Match l in System.Text.RegularExpressions.Regex.Matches(cmd, "-agent(?:path|lib):(?!jdwp)(\\S+)"))
			{
				yield return new ValueTuple<Severity, string>(Severity.Medium, "native JVM agent " + l.Value);
			}
			foreach (Match k in System.Text.RegularExpressions.Regex.Matches(cmd, "-Xbootclasspath/a:(\\S+)"))
			{
				yield return new ValueTuple<Severity, string>(Severity.Low, "extra boot classpath " + k.Groups[1].Value);
			}
			foreach (Match j in System.Text.RegularExpressions.Regex.Matches(cmd, "-Dfabric\\.addMods=\\S+"))
			{
				yield return new ValueTuple<Severity, string>(Severity.Medium, "mods loaded from outside the mods folder: " + j.Value);
			}
			foreach (Match i in System.Text.RegularExpressions.Regex.Matches(cmd, "-Djava\\.system\\.class\\.loader=\\S+"))
			{
				yield return new ValueTuple<Severity, string>(Severity.Medium, "class loader replaced: " + i.Value);
			}
			if (System.Text.RegularExpressions.Regex.IsMatch(cmd, "-noverify|-Xverify:none"))
				yield return new ValueTuple<Severity, string>(Severity.Low, "bytecode verification disabled");
		}
	}
	public static class ModuleCheck
	{
		private static readonly Regex OsTemp = new Regex("\\\\(lwjgl_[^\\\\]+\\\\|jna\\d+\\.dll$|lib(?:opus|rnnoise|speex|lame)4j-[0-9a-f]+\\\\)", RegexOptions.IgnoreCase);

		public static List<string> TrustedDirs(string javaExe, IEnumerable<GameDir> games)
		{
			List<string> t = new List<string>
			{
				Environment.GetFolderPath(Environment.SpecialFolder.Windows),
				Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
				Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)
			};
			string home = Path.GetDirectoryName(Path.GetDirectoryName(javaExe));
			if (home != null && home.Length > 3)
				t.Add(home);
			string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
			foreach (GameDir g in games)
			{
				t.Add(g.Path);
				t.Add(LauncherRoot(g.Path, profile));
			}
			return t.Where((string x) => !string.IsNullOrEmpty(x)).ToList();
		}

		public static string LauncherRoot(string gameDir, string profile)
		{
			string rel = Path.GetRelativePath(profile, gameDir);
			if (rel.StartsWith("..") || Path.IsPathRooted(rel))
				return gameDir;
			string[] seg = rel.Split('\\');
			bool flag;
			switch (seg[0])
			{
			case "Downloads":
			case "Desktop":
			case "Documents":
				flag = true;
				break;
			default:
				flag = false;
				break;
			}
			if (flag)
				return gameDir;
			return Path.Combine(profile, StaticCompat.Join('\\', seg.Take((!seg[0].Equals("AppData", StringComparison.OrdinalIgnoreCase)) ? 1 : 3)));
		}

		[return: TupleElementNames(new string[] { "Sev", "Why" })]
		public static ValueTuple<Severity, string>? Classify(string path, bool exists, Signatures sigs, IReadOnlyCollection<string> trusted, Func<string, string> signerOf)
		{
			if (!exists)
				return new ValueTuple<Severity, string>(Severity.Medium, "file no longer on disk (deleted after being loaded)");
			ValueTuple<SigEntry, Severity, string>? valueTuple = sigs.MatchName(Path.GetFileNameWithoutExtension(path), false);
			if (valueTuple.HasValue)
			{
				ValueTuple<SigEntry, Severity, string> i = valueTuple.GetValueOrDefault();
				return new ValueTuple<Severity, string>(i.Item2, i.Item3);
			}
			if (path.Contains("\\Desktop\\", StringComparison.OrdinalIgnoreCase) || path.Contains("\\Downloads\\", StringComparison.OrdinalIgnoreCase))
				return new ValueTuple<Severity, string>(Severity.Medium, "loaded from Desktop/Downloads");
			if (trusted.Any((string d) => path.StartsWith(d + "\\", StringComparison.OrdinalIgnoreCase)) || OsTemp.IsMatch(path))
				return null;
			if (signerOf(path) != null)
				return null;
			return new ValueTuple<Severity, string>(Severity.Low, "unsigned DLL outside the usual folders");
		}
	}
	public sealed class MinecraftProcessModule : IScanModule
	{
		private Signatures _sigs;

		private static readonly string[] Words = new string[21]
		{
			"KillAura", "TriggerBot", "AimAssist", "AutoCrystal", "CrystalAura", "AnchorAura", "AutoAnchor", "HoverTotem", "AutoDoubleHand", "AutoHitCrystal",
			"ShieldDisabler", "SelfDestruct", "Kill Aura", "Trigger Bot", "Aim Assist", "Auto Crystal", "Crystal Aura", "Anchor Aura", "Hover Totem", "Auto Double Hand",
			"Self Destruct"
		};

		private static readonly string[] Layouts = new string[9] { "/modules/combat/", "/module/combat/", "/hacks/combat/", "/features/combat/", "/modules/ghost/", "/modules/crystal/", "/modules/impl/combat/", "/module/impl/combat/", "/module/modules/combat/" };

		public string Name
		{
			get
			{
				return "Minecraft process";
			}
		}

		public MinecraftProcessModule(Signatures sigs)
		{
			_sigs = sigs;
		}

		public static bool IsGame(string cmd)
		{
			return System.Text.RegularExpressions.Regex.IsMatch(cmd, "net\\.minecraft|net\\.fabricmc|knotclient|cpw\\.mods|net\\.neoforged|--gameDir|--accessToken|lunarclient|badlion|feather|labymod|org\\.quiltmc|theseus", RegexOptions.IgnoreCase);
		}

		public static Severity? JudgeMemory(int words, int layouts)
		{
			if ((layouts <= 0 || words < 3) && words < 4)
				return null;
			return Severity.Medium;
		}

		public IEnumerable<Finding> Run(ScanContext ctx)
		{
			ValueTuple<List<ValueTuple<int, string, string>>, string> valueTuple = JavaProcesses();
			List<ValueTuple<int, string, string>> procs = valueTuple.Item1;
			string err = valueTuple.Item2;
			if (err != null)
			{
				yield return Forensics.Skipped("Java processes", err);
				yield break;
			}
			if (procs.Count == 0)
			{
				yield return new Finding(Name, Severity.Info, "No Java process running", "DLL and memory analysis skipped: start Minecraft and rerun the scan.");
				yield break;
			}
			Dictionary<string, SigEntry> patterns = _sigs.Entries.SelectMany((SigEntry e) => (e.Packages ?? Array.Empty<string>()).Select((string p) => new ValueTuple<string, SigEntry>(p, e))).GroupBy((ValueTuple<string, SigEntry> x) => x.Item1).ToDictionary((IGrouping<string, ValueTuple<string, SigEntry>> g) => g.Key, (IGrouping<string, ValueTuple<string, SigEntry>> g) => g.First().Item2);
			foreach (var item in procs)
			{
				int pid = item.Item1;
				string exe = item.Item2;
				string cmd = item.Item3;
				yield return new Finding(Name, Severity.Info, string.Format("Java process PID {0}", pid), exe + " " + cmd, null, "process");
				foreach (var item2 in ProcessRules.JavaRules(cmd, _sigs))
				{
					Severity sev = item2.Item1;
					string title = item2.Item2;
					string ev = item2.Item3;
					yield return new Finding(Name, sev, title, string.Format("PID {0}: {1}", pid, ev));
				}
				foreach (Finding item3 in Dlls(pid, exe, ctx))
				{
					yield return item3;
				}
				foreach (MemoryScanner.SuspiciousThread t in MemoryScanner.SuspiciousThreads(pid))
				{
					yield return new Finding(Name, Severity.Medium, "Thread started outside any module inside the game (typical of injected code)", string.Format("PID {0}: thread {1} starts at 0x{2:X} in {3}", pid, t.Tid, t.Start, t.Region));
				}
				int pid2 = pid;
				string k;
				IReadOnlyCollection<string> patterns2;
				if (IsGame(cmd))
				{
					Dictionary<string, SigEntry>.KeyCollection keys = patterns.Keys;
					string[] words2 = Words;
					string[] layouts2 = Layouts;
					int num = 0;
					string[] array = new string[keys.Count + words2.Length + layouts2.Length];
					foreach (string item4 in keys)
					{
						k = (array[num] = item4);
						num++;
					}
					string[] array2 = words2;
					for (int i = 0; i < array2.Length; i++)
					{
						k = (array[num] = array2[i]);
						num++;
					}
					array2 = layouts2;
					for (int i = 0; i < array2.Length; i++)
					{
						k = (array[num] = array2[i]);
						num++;
					}
					patterns2 = (array);
				}
				else
					patterns2 = (patterns.Keys.ToArray());
				MemoryScanner.Result r = MemoryScanner.Scan(pid2, patterns2, TimeSpan.FromSeconds(90.0));
				if (r.Error != null)
				{
					yield return Forensics.Skipped("Memory", r.Error);
					continue;
				}
				List<string> words = r.Hits.Keys.Where(((IEnumerable<string>)Words).Contains<string>).ToList();
				List<string> layouts = r.Hits.Keys.Where(((IEnumerable<string>)Layouts).Contains<string>).ToList();
				Severity? severity = JudgeMemory(words.Select((string w) => w.Replace(" ", "")).Distinct().Count(), layouts.Count);
				if (severity.HasValue)
				{
					Severity ms = severity.GetValueOrDefault();
					yield return new Finding(Name, ms, "\u00c0 v\u00e9rifier : noms de modules suspects dans la m\u00e9moire du jeu", string.Format("PID {0}: {1} \u2014 code or menu of a client, even if no jar is left on disk", pid, string.Join(", ", words.Concat(layouts))), null, "trace");
				}
				foreach (KeyValuePair<string, ulong> item5 in r.Hits.Where((KeyValuePair<string, ulong> h) => patterns.ContainsKey(h.Key)))
				{
					ulong v;
					item5.Deconstruct(out k, out v);
					string p2 = k;
					ulong addr2 = v;
					yield return new Finding(Name, patterns[p2].Severity, patterns[p2].Name + " found in game memory", string.Format("PID {0}: class path \"{1}\" at 0x{2:X} (code loaded now or earlier in this session)", pid, p2, addr2), null, "trace");
				}
				foreach (var mappedPe in r.MappedPes)
				{
					ulong addr = mappedPe.Item1;
					ulong size = mappedPe.Item2;
					yield return new Finding(Name, Severity.Medium, "Manually mapped PE image in the game (typical of DLL injection)", string.Format("PID {0}: private memory at 0x{1:X}, {2} KB, starts with an MZ/PE header without being loaded by Windows", pid, addr, size / 1024));
				}
				yield return new Finding(Name, Severity.Info, string.Format("Memory scanned (PID {0})", pid), string.Format("{0} MB read{1}", r.Bytes >> 20, r.Truncated ? " \u2014 STOPPED EARLY (time/size cap), result incomplete" : ""));
			}
		}

		private IEnumerable<Finding> Dlls(int pid, string exe, ScanContext ctx)
		{
			List<ProcessModule> mods = null;
			string why = null;
			try
			{
				mods = Process.GetProcessById(pid).Modules.Cast<ProcessModule>().ToList();
			}
			catch (Exception ex)
			{
				why = ex.Message;
			}
			if (mods == null)
			{
				yield return Forensics.Skipped("Loaded DLLs", string.Format("PID {0}: {1} (run as administrator)", pid, why));
				yield break;
			}
			List<string> trusted = ModuleCheck.TrustedDirs(exe, ctx.GameDirs);
			int flagged = 0;
			foreach (ProcessModule item in mods)
			{
				string path = item.FileName.Replace("\\\\?\\", "");
				ValueTuple<Severity, string>? valueTuple = ModuleCheck.Classify(path, File.Exists(path), _sigs, trusted, Authenticode.Signer);
				if (valueTuple.HasValue)
				{
					ValueTuple<Severity, string> valueOrDefault = valueTuple.GetValueOrDefault();
					Severity sev = valueOrDefault.Item1;
					string reason = valueOrDefault.Item2;
					flagged++;
					yield return new Finding(Name, sev, "Suspicious DLL loaded in Java: " + Path.GetFileName(path), string.Format("PID {0}: {1} \u2014 {2}", pid, path, reason), null, "dll");
				}
			}
			yield return new Finding(Name, Severity.Info, string.Format("{0} DLLs loaded in PID {1}", mods.Count, pid), string.Format("{0} flagged", flagged));
		}

		[return: TupleElementNames(new string[] { "List", "Err", "Pid", "Exe", "Cmd" })]
		private static ValueTuple<List<ValueTuple<int, string, string>>, string> JavaProcesses()
		{
			try
			{
				using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT ProcessId, ExecutablePath, CommandLine FROM Win32_Process WHERE Name='java.exe' OR Name='javaw.exe'"))
				{
					List<ValueTuple<int, string, string>> i = new List<ValueTuple<int, string, string>>();
					foreach (ManagementObject o in s.Get())
					{
						i.Add(new ValueTuple<int, string, string>((int)(uint)o["ProcessId"], o["ExecutablePath"] as string, (o["CommandLine"] as string) ?? ""));
					}
					return new ValueTuple<List<ValueTuple<int, string, string>>, string>(i, null);
				}
			}
			catch (Exception e)
			{
				return new ValueTuple<List<ValueTuple<int, string, string>>, string>(new List<ValueTuple<int, string, string>>(), e.Message);
			}
		}
	}
	public static class ProcessInfo
	{
		public static int Parent(int pid)
		{
			try
			{
				using (ManagementObjectSearcher s = new ManagementObjectSearcher(string.Format("SELECT ParentProcessId FROM Win32_Process WHERE ProcessId={0}", pid)))
					using (ManagementObjectCollection.ManagementObjectEnumerator managementObjectEnumerator = s.Get().GetEnumerator())
					{
						if (managementObjectEnumerator.MoveNext())
							return (int)(uint)((ManagementObject)managementObjectEnumerator.Current)["ParentProcessId"];
					}
			}
			catch
			{
			}
			return -1;
		}

		public static string CommandLine(int pid)
		{
			try
			{
				using (ManagementObjectSearcher s = new ManagementObjectSearcher(string.Format("SELECT CommandLine FROM Win32_Process WHERE ProcessId={0}", pid)))
					using (ManagementObjectCollection.ManagementObjectEnumerator managementObjectEnumerator = s.Get().GetEnumerator())
					{
						if (managementObjectEnumerator.MoveNext())
							return ((ManagementObject)managementObjectEnumerator.Current)["CommandLine"] as string;
					}
			}
			catch
			{
			}
			return null;
		}
	}
	public static class ProcessRules
	{
		private static readonly string[] UserFolders = new string[4] { "\\Desktop\\", "\\Downloads\\", "\\AppData\\Local\\Temp\\", "\\Temp\\" };

		private static readonly Regex JarRxCache = new Regex("(?:^|\\s)-jar\\s+(?:\"([^\"]+)\"|(\\S+))", RegexOptions.IgnoreCase);

		private static Regex JarRx()
		{
			return JarRxCache;
		}

		private static bool InUserFolder(string path)
		{
			return UserFolders.Any((string d) => path.Contains(d, StringComparison.OrdinalIgnoreCase));
		}

		[return: TupleElementNames(new string[] { "Sev", "Title", "Evidence" })]
		public static IEnumerable<ValueTuple<Severity, string, string>> Generic(string name, string path, Signatures sigs)
		{
			ValueTuple<SigEntry, Severity, string>? valueTuple = sigs.MatchName(name, false);
			if (valueTuple.HasValue)
			{
				ValueTuple<SigEntry, Severity, string> i = valueTuple.GetValueOrDefault();
				yield return new ValueTuple<Severity, string, string>(i.Item2, "Running: " + i.Item1.Name + " (" + i.Item1.Category + ")", name + " " + path + " \u2014 " + i.Item3);
			}
			else if (path != null && InUserFolder(path) && Authenticode.Signer(path) == null)
			{
				yield return new ValueTuple<Severity, string, string>(Severity.Low, "Unsigned program running from a user folder", name + " " + path);
			}
		}

		[return: TupleElementNames(new string[] { "Sev", "Title", "Evidence" })]
		public static IEnumerable<ValueTuple<Severity, string, string>> JavaRules(string cmd, Signatures sigs)
		{
			Match i = JarRx().Match(cmd);
			if (i.Success)
			{
				string jar = (i.Groups[1].Success ? i.Groups[1].Value : i.Groups[2].Value);
				ValueTuple<SigEntry, Severity, string>? sig = sigs.MatchName(Path.GetFileNameWithoutExtension(jar), false);
				bool user = InUserFolder(jar);
				yield return new ValueTuple<Severity, string, string>(sig.HasValue ? sig.GetValueOrDefault().Item2 : ((!user) ? Severity.Low : Severity.Medium), (!sig.HasValue) ? "Java started with -jar (not a normal Minecraft launch)" : ("Java -jar: " + sig.GetValueOrDefault().Item1.Name), jar + (user ? " (user folder)" : "") + " \u2014 may be legitimate (server, launcher), check what it is");
			}
			foreach (var item in CmdLine.Flags(cmd, sigs))
			{
				Severity sev = item.Item1;
				string why = item.Item2;
				yield return new ValueTuple<Severity, string, string>(sev, "Suspicious JVM argument", why);
			}
		}
	}
	public sealed class RenameLogModule : IScanModule
	{
		private struct FileIdDesc
		{
			public int Size;

			public int Type;

			public long FileId;

			public long Pad;
		}

		private Signatures _sigs;

		private string _drive;

		private const uint RenameOld = 4096u;

		private const uint RenameNew = 8192u;

		private const int MaxEvents = 3000;

		private static readonly string[] Exe = new string[16]
		{
			".jar", ".exe", ".dll", ".zip", ".rar", ".7z", ".bat", ".cmd", ".ps1", ".ahk",
			".lua", ".disabled", ".off", ".msi", ".scr", ".lnk"
		};

		private static readonly string[] Transit = new string[14]
		{
			".tmp", ".temp", ".crdownload", ".part", ".partial", ".download", ".opdownload", ".old", ".bak", ".new",
			".disabled", ".off", ".pending", ".update"
		};

		public string Name
		{
			get
			{
				return "Rename log";
			}
		}

		public RenameLogModule(Signatures sigs, string drive = "C")
		{
			_sigs = sigs;
			_drive = drive;
		}

		[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
		private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);

		[DllImport("kernel32.dll", SetLastError = true)]
		private static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, int inSize, byte[] outBuf, int outSize, out int ret, IntPtr ov);

		[DllImport("kernel32.dll", SetLastError = true)]
		private static extern SafeFileHandle OpenFileById(SafeFileHandle hint, ref FileIdDesc id, uint access, uint share, IntPtr sec, uint flags);

		[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
		private static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder path, uint len, uint flags);

		private static string FolderOf(SafeFileHandle vol, long parent, Dictionary<long, string> cache)
		{
			string c;
			if (cache.TryGetValue(parent, out c))
				return c;
			string path = null;
			try
			{
				FileIdDesc fileIdDesc = default(FileIdDesc);
				fileIdDesc.Size = 24;
				fileIdDesc.Type = 0;
				fileIdDesc.FileId = parent;
				FileIdDesc d = fileIdDesc;
				using (SafeFileHandle h = OpenFileById(vol, ref d, 128u, 7u, IntPtr.Zero, 33554432u))
				{
					if (!h.IsInvalid)
					{
						StringBuilder sb = new StringBuilder(520);
						if (GetFinalPathNameByHandleW(h, sb, 520u, 0u) != 0)
							path = sb.ToString().Replace("\\\\?\\", "");
					}
				}
			}
			catch
			{
			}
			return cache[parent] = path;
		}

		public static void Collect(byte[] buf, int got, Dictionary<long, ValueTuple<string, long>> pending, List<ValueTuple<string, string, long, DateTimeOffset>> renames, ref DateTimeOffset? first)
		{
			int len;
			for (int o = 8; o + 60 <= got; o += len)
			{
				len = BitConverter.ToInt32(buf, o);
				if (len <= 0 || o + len > got)
					break;
				if (BitConverter.ToUInt16(buf, o + 4) != 2)
					continue;
				DateTimeOffset? dateTimeOffset = Forensics.FileTime(BitConverter.ToInt64(buf, o + 32));
				if (!dateTimeOffset.HasValue)
					continue;
				DateTimeOffset t = dateTimeOffset.GetValueOrDefault();
				DateTimeOffset valueOrDefault = first.GetValueOrDefault();
				if (!first.HasValue)
				{
					valueOrDefault = t;
					first = valueOrDefault;
				}
				uint reason = BitConverter.ToUInt32(buf, o + 40);
				if ((reason & 0x3000u) != 0)
				{
					long frn = BitConverter.ToInt64(buf, o + 8);
					long parent = BitConverter.ToInt64(buf, o + 16);
					string name = Encoding.Unicode.GetString(buf, o + BitConverter.ToUInt16(buf, o + 58), BitConverter.ToUInt16(buf, o + 56));
					ValueTuple<string, long> old;
					if ((reason & 0x1000u) != 0)
						pending[frn] = new ValueTuple<string, long>(name, parent);
					else if (pending.Remove(frn, out old) && !old.Item1.Equals(name, StringComparison.OrdinalIgnoreCase))
					{
						renames.Add(new ValueTuple<string, string, long, DateTimeOffset>(old.Item1, name, parent, t));
					}
				}
			}
		}

		private static string Ext(string n)
		{
			return Path.GetExtension(n).ToLowerInvariant();
		}

		public static bool Disguised(string oldName, string newName)
		{
			string a = Ext(oldName);
			string b = Ext(newName);
			if (Disguised_Prog_18_0(a) != Disguised_Prog_18_0(b) && !Transit.Contains(a) && !Transit.Contains(b) && !Exe.Contains(Disguised_Prog_18_0(a) ? b : a) && !newName.StartsWith("$R"))
				return !oldName.StartsWith("$R");
			return false;
		}

		private static bool Relevant(string n)
		{
			if (!Exe.Contains(Ext(n)))
				return n.Contains(".jar", StringComparison.OrdinalIgnoreCase);
			return true;
		}

		public IEnumerable<Finding> Run(ScanContext ctx)
		{
			foreach (Finding item3 in Tamper())
			{
				yield return item3;
			}
			using (SafeFileHandle h = CreateFileW("\\\\.\\" + _drive + ":", 2147483648u, 3u, IntPtr.Zero, 3u, 0u, IntPtr.Zero))
			{
				if (h.IsInvalid)
				{
					yield return Forensics.Skipped(Name, "access denied, run as administrator");
					yield break;
				}
				byte[] info = new byte[56];
				int ret;
				if (!DeviceIoControl(h, 590068u, Array.Empty<byte>(), 0, info, info.Length, out ret, IntPtr.Zero))
				{
					yield return Forensics.Skipped(Name, "USN journal not available");
					yield break;
				}
				long id = BitConverter.ToInt64(info, 0);
				long start = BitConverter.ToInt64(info, 8);
				long end = BitConverter.ToInt64(info, 16);
				Dictionary<long, ValueTuple<string, long>> pending = new Dictionary<long, ValueTuple<string, long>>();
				Dictionary<long, string> folders = new Dictionary<long, string>();
				List<ValueTuple<string, string, long, DateTimeOffset>> renames = new List<ValueTuple<string, string, long, DateTimeOffset>>();
				DateTimeOffset? first = null;
				byte[] buf = new byte[1048576];
				while (start < end)
				{
					byte[] req = new byte[40];
					BitConverter.GetBytes(start).CopyTo(req, 0);
					BitConverter.GetBytes(uint.MaxValue).CopyTo(req, 8);
					BitConverter.GetBytes(id).CopyTo(req, 32);
					int got;
					if (!DeviceIoControl(h, 590011u, req, req.Length, buf, buf.Length, out got, IntPtr.Zero) || got <= 8)
						break;
					start = BitConverter.ToInt64(buf, 0);
					Collect(buf, got, pending, renames, ref first);
				}
				yield return (!first.HasValue) ? new Finding(Name, Severity.Medium, "USN journal is empty", "No record at all: the journal was probably wiped right before the check.") : new Finding(Evidence: string.Format("Oldest record: {0:yyyy-MM-dd HH:mm}. {1}", first.GetValueOrDefault(), (first > DateTimeOffset.Now.AddHours(-1.0)) ? "Less than 1 h of history: the journal was probably wiped (fsutil usn deletejournal) right before the check." : "Renames before this date are not visible."), Module: Name, Severity: (first > DateTimeOffset.Now.AddHours(-1.0)) ? Severity.Medium : Severity.Info, Title: "USN journal coverage");
				int shown = 0;
				foreach (var r2 in renames.Where((ValueTuple<string, string, long, DateTimeOffset> r) => (Relevant(r.Item1) || Relevant(r.Item2)) && (!ModrinthApp.Owns(r.Item1) || !ModrinthApp.Owns(r.Item2))).OrderByDescending((ValueTuple<string, string, long, DateTimeOffset> r) => r.Item4))
				{
					string folder = FolderOf(h, r2.Item3, folders);
					ValueTuple<SigEntry, Severity, string>? oldHit = _sigs.MatchName(Path.GetFileNameWithoutExtension(r2.Item1));
					ValueTuple<SigEntry, Severity, string>? newHit = _sigs.MatchName(Path.GetFileNameWithoutExtension(r2.Item2));
					bool disguise = Disguised(r2.Item1, r2.Item2) && (folder == null || folder.Contains("\\Users\\", StringComparison.OrdinalIgnoreCase) || (!folder.StartsWith(_drive + ":\\Windows", StringComparison.OrdinalIgnoreCase) && !folder.Contains("\\Program Files", StringComparison.OrdinalIgnoreCase)));
					bool inGame = folder != null && ctx.GameDirs.Any((GameDir g) => folder.StartsWith(g.Path, StringComparison.OrdinalIgnoreCase));
					string why;
					Severity sev;
					if (oldHit.HasValue)
					{
						ValueTuple<SigEntry, Severity, string> oh = oldHit.GetValueOrDefault();
						if (!newHit.HasValue)
						{
							Severity item = oh.Item2;
							string text = "KNOWN CHEAT NAME RENAMED TO SOMETHING ELSE (" + oh.Item1.Name + ")";
							why = text;
							sev = item;
							goto IL_063b;
						}
					}
					if (newHit.HasValue)
					{
						ValueTuple<SigEntry, Severity, string> nh = newHit.GetValueOrDefault();
						Severity item2 = nh.Item2;
						string text = "renamed to a known cheat name (" + nh.Item1.Name + ")";
						why = text;
						sev = item2;
					}
					else if (!disguise)
					{
						if (!inGame || (!(Ext(r2.Item1) == ".jar") && !(Ext(r2.Item2) == ".jar")))
						{
							sev = Severity.Info;
							why = "renamed";
						}
						else
						{
							sev = Severity.Low;
							why = "renamed inside a Minecraft folder";
						}
					}
					else
					{
						string text = "extension changed " + Ext(r2.Item1) + " -> " + ((Ext(r2.Item2).Length == 0) ? "(none)" : Ext(r2.Item2)) + " (from " + ((Ext(r2.Item1).Length == 0) ? "no extension" : Ext(r2.Item1)) + ")";
						why = text;
						sev = Severity.Medium;
					}
					goto IL_063b;
					IL_063b:
					if (shown++ >= 3000)
					{
						yield return new Finding(Name, Severity.Info, "Rename log truncated", string.Format("Only the {0} most recent renames are shown.", 3000));
						yield break;
					}
					yield return new Finding(Name, sev, "Renamed: " + r2.Item1 + "  \u2192  " + r2.Item2, (folder ?? "(folder deleted or unreadable)") + " \u2014 " + why, r2.Item4, (sev >= Severity.Medium) ? "trace" : "rename");
				}
			}
		}

		private IEnumerable<Finding> Tamper()
		{
			ValueTuple<string, int>[] array = new ValueTuple<string, int>[2]
			{
				new ValueTuple<string, int>("System", 104),
				new ValueTuple<string, int>("Security", 1102)
			};
			for (int i = 0; i < array.Length; i++)
			{
				ValueTuple<string, int> valueTuple = array[i];
				string log = valueTuple.Item1;
				int ev = valueTuple.Item2;
				List<Finding> found = new List<Finding>();
				try
				{
					using (EventLogReader rd = new EventLogReader(new EventLogQuery(log, PathType.LogName, string.Format("*[System[(EventID={0}) and TimeCreated[timediff(@SystemTime) <= 604800000]]]", ev))))
					{
						for (EventRecord e = rd.ReadEvent(); e != null; e = rd.ReadEvent())
						{
							using (e)
							{
								string name = Name;
								string title = "Windows " + log + " event log was cleared";
								string evidence = string.Format("Event {0} at {1:yyyy-MM-dd HH:mm}: someone erased traces", ev, e.TimeCreated);
								DateTime? timeCreated = e.TimeCreated;
								DateTimeOffset? time;
								if (timeCreated.HasValue)
								{
									DateTime tc = timeCreated.GetValueOrDefault();
									time = new DateTimeOffset(tc);
								}
								else
									time = null;
								found.Add(new Finding(name, Severity.Medium, title, evidence, time, "trace"));
							}
						}
					}
				}
				catch
				{
				}
				foreach (Finding item in found)
				{
					yield return item;
				}
			}
		}

		internal static bool Disguised_Prog_18_0(string e)
		{
			switch (e)
			{
			case ".jar":
			case ".exe":
			case ".dll":
				return true;
			default:
				return false;
			}
		}
	}
	public static class Tool
	{
		public const string Version = "0.6.0";
	}
	public static class Levels
	{
		public static string Label(this Severity s)
		{
			switch (s)
			{
			case Severity.High:
				return "Cheat connu";
			case Severity.Medium:
				return "\u00c0 v\u00e9rifier";
			case Severity.Low:
				return "Faible";
			default:
				return "Info";
			}
		}
	}
	public sealed class ReportMeta
	{
		public DateTimeOffset At { get; set/*init*/; }

		public bool Admin { get; set/*init*/; }

		public int Instances { get; set/*init*/; }

		public string Note { get; set/*init*/; }

		public ReportMeta(DateTimeOffset At, bool Admin, int Instances, string Note = null)
		{
			this.At = At;
			this.Admin = Admin;
			this.Instances = Instances;
			this.Note = Note;
		}

		private ReportMeta(ReportMeta original)
		{
			At = original.At;
			Admin = original.Admin;
			Instances = original.Instances;
			Note = original.Note;
		}

	}
	public sealed class Verdict
	{
		public int Score { get; set/*init*/; }

		public string Label { get; set/*init*/; }

		public int High { get; set/*init*/; }

		public int Medium { get; set/*init*/; }

		public int Low { get; set/*init*/; }

		public Verdict(int Score, string Label, int High, int Medium, int Low)
		{
			this.Score = Score;
			this.Label = Label;
			this.High = High;
			this.Medium = Medium;
			this.Low = Low;
		}

		private Verdict(Verdict original)
		{
			Score = original.Score;
			Label = original.Label;
			High = original.High;
			Medium = original.Medium;
			Low = original.Low;
		}

	}
	public static class Scoring
	{
		[StructLayout(LayoutKind.Auto)]
		private struct Closure0_0
		{
			public List<Finding> d;
		}

		public static Verdict Score(IEnumerable<Finding> all)
		{
			Closure0_0 _c__DisplayClass0_ = default(Closure0_0);
			_c__DisplayClass0_.d = all.Where((Finding f) => f.Severity > Severity.Info && f.Module != "Correlation").GroupBy((Finding f) => new ValueTuple<string, string>(f.Module, System.Text.RegularExpressions.Regex.Replace(f.Title, " \\d+ min from an elysiasmp connection$", ""))).Select((IGrouping<ValueTuple<string, string>, Finding> g) => g.First())
				.ToList();
			int hi = Score_Count_0_3(Severity.High, ref _c__DisplayClass0_);
			int me = Score_Count_0_3(Severity.Medium, ref _c__DisplayClass0_);
			int lo = Score_Count_0_3(Severity.Low, ref _c__DisplayClass0_);
			string label = ((hi > 0) ? string.Format("{0} cheat(s) connu(s){1}", hi, (me > 0) ? string.Format(", {0} \u00e9l\u00e9ment(s) \u00e0 v\u00e9rifier", me) : "") : ((me > 0) ? string.Format("{0} \u00e9l\u00e9ment(s) \u00e0 v\u00e9rifier", me) : "Rien de notable (v\u00e9rifie quand m\u00eame la liste des mods)"));
			return new Verdict(hi + me, label, hi, me, lo);
		}

		private static int Score_Count_0_3(Severity s, ref Closure0_0 P_1)
		{
			return P_1.d.Count((Finding f) => f.Severity == s);
		}
	}
	public static class ReportBuilder
	{
		[StructLayout(LayoutKind.Auto)]
		private struct Closure4_0
		{
			public StringBuilder sb;
		}

		private static readonly JsonSerializerOptions Opts = new JsonSerializerOptions(JsonSerializerDefaults.Web)
		{
			WriteIndented = true,
			Converters = { (object)new JsonStringEnumConverter() }
		};

		private static IEnumerable<Finding> Sorted(IEnumerable<Finding> f)
		{
			return f.OrderByDescending((Finding x) => x.Severity).ThenBy((Finding x) => x.Time);
		}

		public static string Json(IReadOnlyList<Finding> all, ReportMeta meta)
		{
			return JsonSerializer.Serialize(new
			{
				tool = "0.6.0",
				meta = meta,
				verdict = Scoring.Score(all),
				findings = Sorted(all)
			}, Opts);
		}

		public static string Text(IReadOnlyList<Finding> all, ReportMeta meta)
		{
			Verdict v = Scoring.Score(all);
			StringBuilder sb = new StringBuilder(string.Format("Rapport SS \u2014 {0} \u2014 {1:yyyy-MM-dd HH:mm}\n", v.Label, meta.At));
			sb.AppendLine(string.Format("Cheats connus {0} \u00b7 \u00c0 v\u00e9rifier {1} \u00b7 Faibles {2} \u00b7 admin {3} \u00b7 {4} instance(s)", v.High, v.Medium, v.Low, meta.Admin ? "oui" : "non", meta.Instances));
			if (!string.IsNullOrWhiteSpace(meta.Note))
				sb.AppendLine("Note : " + meta.Note);
			foreach (Finding f2 in Sorted(all).Where((Finding f) => f.Severity > Severity.Info))
			{
				string[] obj = new string[7]
				{
					"\n[",
					f2.Severity.Label(),
					"] ",
					f2.Title,
					"\n  ",
					f2.Evidence,
					null
				};
				DateTimeOffset? time = f2.Time;
				object obj2;
				if (time.HasValue)
				{
					DateTimeOffset t = time.GetValueOrDefault();
					obj2 = string.Format("\n  {0:yyyy-MM-dd HH:mm}", t);
				}
				else
					obj2 = "";
				obj[6] = (string)obj2;
				sb.AppendLine(string.Concat(obj));
			}
			return sb.ToString();
		}

		public static string Html(IReadOnlyList<Finding> all, ReportMeta meta, bool includeInfo = true)
		{
			Verdict v = Scoring.Score(all);
			Closure4_0 _c__DisplayClass4_ = default(Closure4_0);
			_c__DisplayClass4_.sb = new StringBuilder();
			_c__DisplayClass4_.sb.Append("<!doctype html><meta charset=utf-8><title>Rapport SS</title><style>").Append("body{font:14px/1.45 'Segoe UI',sans-serif;background:#12151a;color:#e6e8eb;margin:0;padding:28px 36px}").Append("h1{font:600 22px Bahnschrift,'Segoe UI',sans-serif;margin:0 0 4px}.m{color:#8b92a0}")
				.Append("table{border-collapse:collapse;width:100%;margin-top:14px}td{padding:6px 10px;border-top:1px solid #272c34;vertical-align:top}")
				.Append(".e{font:12px Consolas,monospace;color:#aab1bd;word-break:break-all}.High{color:#ff6b66}.Medium{color:#ffa23a}.Low{color:#c8b87a}.Info{color:#6c7380}")
				.Append("details{margin-top:22px}summary{cursor:pointer;color:#8b92a0}</style>");
			_c__DisplayClass4_.sb.Append(string.Format("<h1>{0}</h1><div class=m>{1:yyyy-MM-dd HH:mm} \u00b7 Elysia SS {2} \u00b7 {3} \u00b7 {4} instance(s) Minecraft \u00b7 cheats connus {5}, \u00e0 v\u00e9rifier {6}, faibles {7}</div>", Html_E_4_0(v.Label), meta.At, "0.6.0", meta.Admin ? "administrateur" : "sans droits admin", meta.Instances, v.High, v.Medium, v.Low));
			if (!string.IsNullOrWhiteSpace(meta.Note))
				_c__DisplayClass4_.sb.Append("<p>Note : " + Html_E_4_0(meta.Note) + "</p>");
			Html_Table_4_1(Sorted(all).Where((Finding f) => f.Severity > Severity.Info), ref _c__DisplayClass4_);
			if (includeInfo)
			{
				_c__DisplayClass4_.sb.Append("<details><summary>Informations (inventaire des mods, connexions, contexte)</summary>");
				Html_Table_4_1(Sorted(all).Where((Finding f) => f.Severity == Severity.Info), ref _c__DisplayClass4_);
				_c__DisplayClass4_.sb.Append("</details>");
			}
			return _c__DisplayClass4_.sb.ToString();
		}

		internal static string Html_E_4_0(string s)
		{
			return WebUtility.HtmlEncode(s ?? "");
		}

		private static void Html_Table_4_1(IEnumerable<Finding> rows, ref Closure4_0 P_1)
		{
			P_1.sb.Append("<table>");
			foreach (Finding f in rows)
			{
				P_1.sb.Append(string.Format("<tr><td class={0}>{1}<td class=m>{2:yyyy-MM-dd HH:mm}<td>{3}<td><b>{4}</b><div class=e>{5}</div>", f.Severity, f.Severity.Label(), f.Time, Html_E_4_0(f.Module), Html_E_4_0(f.Title), Html_E_4_0(f.Evidence)));
			}
			P_1.sb.Append("</table>");
		}
	}
	public enum Severity
	{
		Info,
		Low,
		Medium,
		High
	}
	public sealed class Finding
	{
		public string Module { get; set/*init*/; }

		public Severity Severity { get; set/*init*/; }

		public string Title { get; set/*init*/; }

		public string Evidence { get; set/*init*/; }

		public DateTimeOffset? Time { get; set/*init*/; }

		public string Kind
		{
			get;
			set/*init*/;
		}

		public Finding(string Module, Severity Severity, string Title, string Evidence, DateTimeOffset? Time = null, string Kind = null)
		{
			this.Module = Module;
			this.Severity = Severity;
			this.Title = Title;
			this.Evidence = Evidence;
			this.Time = Time;
			this.Kind = Kind;
		}

		private Finding(Finding original)
		{
			Module = original.Module;
			Severity = original.Severity;
			Title = original.Title;
			Evidence = original.Evidence;
			Time = original.Time;
			Kind = original.Kind;
		}

	}
	public sealed class GameDir
	{
		public string Path { get; set/*init*/; }

		public string Launcher { get; set/*init*/; }

		public GameDir(string Path, string Launcher)
		{
			this.Path = Path;
			this.Launcher = Launcher;
		}

		private GameDir(GameDir original)
		{
			Path = original.Path;
			Launcher = original.Launcher;
		}

	}
	public sealed class ScanContext
	{
		public IReadOnlyList<GameDir> GameDirs { get; set/*init*/; }

		public ScanContext(IReadOnlyList<GameDir> GameDirs)
		{
			this.GameDirs = GameDirs;
		}

		private ScanContext(ScanContext original)
		{
			GameDirs = original.GameDirs;
		}

	}
	public interface IScanModule
	{
		string Name { get; }

		IEnumerable<Finding> Run(ScanContext ctx);
	}
	public sealed class ScanResult
	{
		public IReadOnlyList<GameDir> GameDirs { get; set/*init*/; }

		public List<Finding> Findings { get; set/*init*/; }

		public DateTimeOffset At { get; set/*init*/; }

		public bool Admin { get; set/*init*/; }

		public IReadOnlyList<string> Log { get; set/*init*/; }

		public ScanResult(IReadOnlyList<GameDir> GameDirs, List<Finding> Findings, DateTimeOffset At, bool Admin, IReadOnlyList<string> Log)
		{
			this.GameDirs = GameDirs;
			this.Findings = Findings;
			this.At = At;
			this.Admin = Admin;
			this.Log = Log;
		}

		private ScanResult(ScanResult original)
		{
			GameDirs = original.GameDirs;
			Findings = original.Findings;
			At = original.At;
			Admin = original.Admin;
			Log = original.Log;
		}

	}
	public static class Scanner
	{
		private sealed class Closure5_0
		{
			public List<string> log;

			public List<Finding> all;

			public Signatures sigs;

			public ModrinthModule modrinth;

			internal void Run_L_0(string m)
			{
				log.Add(string.Format("[{0:HH:mm:ss}] {1}", DateTime.Now, m));
			}

		}

		[DllImport("shell32.dll")]
		private static extern int SHGetKnownFolderPath(ref Guid id, uint flags, IntPtr token, out IntPtr path);

		private static string KnownFolder(string guid)
		{
			Guid g = new Guid(guid);
			IntPtr p;
			if (SHGetKnownFolderPath(ref g, 0u, IntPtr.Zero, out p) != 0)
				return null;
			string result = Marshal.PtrToStringUni(p);
			Marshal.FreeCoTaskMem(p);
			return result;
		}

		public static string[] TempDirs()
		{
			return new string[2]
			{
				Path.GetTempPath().TrimEnd('\\'),
				Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Temp")
			}.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
		}

		public static string[] ExtraDirs()
		{
			string p = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
			return new string[4]
			{
				KnownFolder("374DE290-123F-4565-9164-39C4925E467B"),
				Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
				Path.Combine(p, "Downloads"),
				Path.Combine(p, "Desktop")
			}.Where((string d) => !string.IsNullOrEmpty(d) && Directory.Exists(d)).Select((string d) => d).Distinct(StringComparer.OrdinalIgnoreCase)
				.ToArray();
		}

		public static List<Finding> Merge(List<Finding> all)
		{
			Dictionary<string, Finding> best = all.Where((Finding f) => f.Severity > Severity.Info && Merge_File_4_0(f) != null).GroupBy((Finding f) => Merge_File_4_0(f)).ToDictionary((IGrouping<string, Finding> g) => g.Key, (IGrouping<string, Finding> g) => g.MaxBy((Finding f) => f.Severity));
			all = all.Select(delegate(Finding f)
			{
				if (f.Severity > Severity.Info)
				{
					string text = Merge_File_4_0(f);
					if (text != null && (object)best[text] != f)
					{
						Finding finding2 = Compat.Copy(f);
						finding2.Severity = Severity.Info;
						return finding2;
					}
				}
				return f;
			}).ToList();
			List<Finding> res = new List<Finding>();
			List<IGrouping<ValueTuple<Severity, string>, Finding>> groups = all.Where(delegate(Finding f)
			{
				bool flag = f.Module == "File content analysis";
				if (flag)
				{
					Severity severity = f.Severity;
					bool flag2 = (((uint)(severity - 1) <= 1u) ? true : false);
					flag = flag2;
				}
				return flag && Merge_File_4_0(f) != null;
			}).GroupBy((Finding f) => new ValueTuple<Severity, string>(f.Severity, Merge_Stem_4_6(f))).Where((IGrouping<ValueTuple<Severity, string>, Finding> g) => g.Count() > 1)
				.ToList();
			HashSet<object> grouped = groups.SelectMany((IGrouping<ValueTuple<Severity, string>, Finding> g) => g).ToHashSet(ReferenceEqualityComparer.Instance);
			res.AddRange(all.Where((Finding f) => !grouped.Contains(f)));
			foreach (IGrouping<ValueTuple<Severity, string>, Finding> item in groups)
			{
				List<Finding> i = item.OrderByDescending((Finding f) => f.Time).ToList();
				Finding finding = Compat.Copy(i[0]);
				finding.Title = string.Format("{0} \u2014 {1} fichiers", i[0].Title, i.Count);
				finding.Evidence = i[0].Evidence + " \u2014 autres copies ou versions : " + string.Join(" ; ", i.Skip(1).Select((Finding f) => f.Evidence.Substring(0, f.Evidence.IndexOf(" \u2014 ", StringComparison.Ordinal))));
				res.Add(finding);
			}
			return res;
		}

		public static ScanResult Run(Signatures sigs, IProgress<string> progress = null)
		{
			Closure5_0 locals0 = new Closure5_0();
			locals0.sigs = sigs;
			locals0.log = new List<string>();
			bool admin = Forensics.IsAdmin();
			locals0.Run_L_0(string.Format("Elysia SS {0}, {1}, Windows {2}", "0.6.0", admin ? "administrateur" : "sans droits administrateur", Environment.OSVersion.Version));
			locals0.all = new List<Finding>();
			if (progress != null)
				progress.Report("Recherche des dossiers Minecraft\u2026");
			IReadOnlyList<GameDir> dirs = Array.Empty<GameDir>();
			Stopwatch sw = Stopwatch.StartNew();
			try
			{
				dirs = LauncherDiscovery.DiscoverDefault();
				locals0.Run_L_0(string.Format("Dossiers Minecraft : {0} en {1:0.0} s", dirs.Count, sw.Elapsed.TotalSeconds));
			}
			catch (Exception e3)
			{
				locals0.all.Add(Forensics.Skipped("Minecraft folder discovery", e3.Message));
				locals0.Run_L_0(string.Format("ERREUR d\u00e9couverte des dossiers : {0}", e3));
			}
			if (admin)
				try
				{
					Process.EnterDebugMode();
				}
				catch
				{
				}
			locals0.modrinth = new ModrinthModule();
			List<string> drives = DriveInfo.GetDrives().Where((DriveInfo d) => d.DriveType == DriveType.Fixed && d.IsReady && d.DriveFormat == "NTFS").Select((DriveInfo d) => d.Name.Substring(0, 1))
				.ToList();
			List<IScanModule> list = new List<IScanModule>();
			list.Add(new ServerLogsModule());
			list.Add(new ModsInventoryModule(() => locals0.all));
			list.Add(new SignaturesModule(locals0.sigs, ExtraDirs().Concat(TempDirs())));
			list.Add(new ProcessesModule(locals0.sigs));
			list.Add(new MinecraftProcessModule(locals0.sigs));
			list.Add(new PrefetchModule(locals0.sigs));
			list.Add(new RegistryExecutionModule(locals0.sigs));
			list.Add(new RecentFilesModule(locals0.sigs));
			list.Add(new RecycleBinModule(locals0.sigs));
			list.AddRange(drives.Select((string d) => new UsnModule(locals0.sigs, d)));
			list.Add(new UsbModule(locals0.sigs));
			list.Add(new GameLogsModule());
			list.Add(new StreamProofModule());
			list.Add(new MacrosModule());
			list.Add(locals0.modrinth);
			list.Add(new CheatContentModule(ExtraDirs().Concat(TempDirs()), () => locals0.modrinth.KnownPaths));
			list.Add(new GameHandlesModule(locals0.sigs));
			list.Add(new SystemTracesModule(locals0.sigs));
			list.AddRange(drives.Select((string d) => new RenameLogModule(locals0.sigs, d)));
			IScanModule[] array = list.ToArray();
			ScanContext ctx = new ScanContext(dirs);
			IScanModule[] array2 = array;
			foreach (IScanModule i in array2)
			{
				if (progress != null)
					progress.Report(i.Name + "\u2026");
				sw.Restart();
				int j = 0;
				try
				{
					foreach (Finding f in i.Run(ctx))
					{
						locals0.all.Add(f);
						j++;
					}
					locals0.Run_L_0(string.Format("{0} : {1} constat(s) en {2:0.0} s", i.Name, j, sw.Elapsed.TotalSeconds));
				}
				catch (Exception e2)
				{
					locals0.all.Add(Forensics.Skipped(i.Name, e2.Message));
					locals0.Run_L_0(string.Format("{0} : ERREUR apr\u00e8s {1} constat(s), {2:0.0} s\n{3}", i.Name, j, sw.Elapsed.TotalSeconds, e2));
				}
			}
			locals0.all = Merge(locals0.all);
			if (progress != null)
				progress.Report("Corr\u00e9lation avec les connexions elysiasmp\u2026");
			try
			{
				locals0.all.AddRange(Correlator.Run(locals0.all, TimeSpan.FromHours(4.0)).ToList());
			}
			catch (Exception e)
			{
				locals0.all.Add(Forensics.Skipped("Correlation", e.Message));
				locals0.Run_L_0(string.Format("ERREUR corr\u00e9lation : {0}", e));
			}
			locals0.Run_L_0(string.Format("Termin\u00e9 : {0} constat(s)", locals0.all.Count));
			return new ScanResult(dirs, locals0.all, DateTimeOffset.Now, admin, locals0.log);
		}

		internal static string Merge_File_4_0(Finding f)
		{
			bool flag;
			switch (f.Module)
			{
			case "Cheat signatures":
			case "Mods of every instance":
			case "File content analysis":
				flag = true;
				break;
			default:
				flag = false;
				break;
			}
			if (flag)
			{
				int i = f.Evidence.IndexOf(" \u2014 ", StringComparison.Ordinal);
				if (i > 0 && Path.IsPathRooted(f.Evidence.Substring(0, i)))
					return f.Evidence.Substring(0, i).ToLowerInvariant();
			}
			return null;
		}

		internal static string Merge_Stem_4_6(Finding f)
		{
			string i = Path.GetFileName(Merge_File_4_0(f));
			string s = System.Text.RegularExpressions.Regex.Replace(i, "[-_ (+]*v?\\d.*$|\\.jar.*$", "");
			if (s.Length <= 2)
				return i;
			return s;
		}
	}
	public sealed class ServerLogsModule : IScanModule
	{
		private string _keyword;

		private static readonly Regex ConnectLineCache = new Regex("^\\[(\\d\\d):(\\d\\d):(\\d\\d)\\].*?Connecting to (\\S+?)(,|\\s|$)", RegexOptions.IgnoreCase);

		private static readonly Regex DateInNameCache = new Regex("^(\\d{4})-(\\d\\d)-(\\d\\d)");

		public string Name
		{
			get
			{
				return "Server connections";
			}
		}

		public ServerLogsModule(string keyword = "elysiasmp")
		{
			_keyword = keyword;
		}

		private static Regex ConnectLine()
		{
			return ConnectLineCache;
		}

		private static Regex DateInName()
		{
			return DateInNameCache;
		}

		public IEnumerable<Finding> Run(ScanContext ctx)
		{
			foreach (GameDir g in ctx.GameDirs)
			{
				foreach (Finding item in ScanServersDat(g))
				{
					yield return item;
				}
				string logs = Path.Combine(g.Path, "logs");
				if (!Directory.Exists(logs))
					continue;
				foreach (string file in Directory.EnumerateFiles(logs, "*.log*").Where((string f) => f.EndsWith(".log") || f.EndsWith(".log.gz")))
				{
					foreach (Finding item2 in ScanLog(g, file))
					{
						yield return item2;
					}
				}
			}
		}

		private IEnumerable<Finding> ScanServersDat(GameDir g)
		{
			string p = Path.Combine(g.Path, "servers.dat");
			if (File.Exists(p))
			{
				byte[] bytes;
				try
				{
					bytes = ReadAll(p);
				}
				catch
				{
					yield break;
				}
				if (Encoding.UTF8.GetString(bytes).Contains(_keyword, StringComparison.OrdinalIgnoreCase))
					yield return new Finding(Name, Severity.Info, _keyword + " saved in server list (" + g.Launcher + ")", p, File.GetLastWriteTime(p), "server-list");
			}
		}

		private IEnumerable<Finding> ScanLog(GameDir g, string file)
		{
			string[] lines;
			try
			{
				lines = ReadLines(file);
			}
			catch
			{
				yield break;
			}
			string name = Path.GetFileName(file);
			Match i = DateInName().Match(name);
			DateTime day = (i.Success ? new DateTime(int.Parse(i.Groups[1].Value), int.Parse(i.Groups[2].Value), int.Parse(i.Groups[3].Value)) : File.GetLastWriteTime(file).Date);
			string[] array = lines;
			foreach (string line in array)
			{
				Match c = ConnectLine().Match(line);
				if (c.Success && c.Groups[4].Value.Contains(_keyword, StringComparison.OrdinalIgnoreCase))
				{
					DateTime t = day + new TimeSpan(int.Parse(c.Groups[1].Value), int.Parse(c.Groups[2].Value), int.Parse(c.Groups[3].Value));
					yield return new Finding(Name, Severity.Info, "Connection to " + c.Groups[4].Value + " (" + g.Launcher + ")", file + ": " + line.Trim(), new DateTimeOffset(t), "connection");
				}
			}
		}

		private static byte[] ReadAll(string path)
		{
			using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
				using (MemoryStream ms = new MemoryStream())
				{
					fs.CopyTo(ms);
					return ms.ToArray();
				}
		}

		private static string[] ReadLines(string path)
		{
			using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
				using (StreamReader r = new StreamReader(path.EndsWith(".gz") ? ((Stream)new GZipStream(fs, CompressionMode.Decompress)) : ((Stream)fs), Encoding.UTF8))
					return r.ReadToEnd().Split('\n');
		}
	}
	public sealed class SigEntry
	{
		public string Name { get; set/*init*/; }

		public string Category { get; set/*init*/; }

		public Severity Severity { get; set/*init*/; }

		public string[] FileNames
		{
			get;
			set/*init*/;
		}

		public string[] Packages
		{
			get;
			set/*init*/;
		}

		public string[] Sha256
		{
			get;
			set/*init*/;
		}

		public SigEntry(string Name, string Category, Severity Severity, string[] FileNames, string[] Packages, string[] Sha256)
		{
			this.Name = Name;
			this.Category = Category;
			this.Severity = Severity;
			this.FileNames = FileNames;
			this.Packages = Packages;
			this.Sha256 = Sha256;
		}

		private SigEntry(SigEntry original)
		{
			Name = original.Name;
			Category = original.Category;
			Severity = original.Severity;
			FileNames = original.FileNames;
			Packages = original.Packages;
			Sha256 = original.Sha256;
		}

	}
	public sealed class Signatures
	{
		private static readonly ConcurrentDictionary<string, System.Text.RegularExpressions.Regex> WordRx = new ConcurrentDictionary<string, System.Text.RegularExpressions.Regex>();

		private static readonly JsonSerializerOptions Opts = new JsonSerializerOptions(JsonSerializerDefaults.Web)
		{
			Converters = { (object)new JsonStringEnumConverter() }
		};

		public int Version { get; set/*init*/; }

		public SigEntry[] Entries { get; set/*init*/; }

		public Signatures(int Version, SigEntry[] Entries)
		{
			this.Version = Version;
			this.Entries = Entries;
		}

		public static string NameHit(SigEntry e, string lowerName)
		{
			string[] array = e.FileNames ?? Array.Empty<string>();
			foreach (string i in array)
			{
				if (lowerName.Contains(i, StringComparison.Ordinal) && WordRx.GetOrAdd(i, (string t) => new System.Text.RegularExpressions.Regex("(?<![a-z])" + System.Text.RegularExpressions.Regex.Escape(t) + "(?![a-z])", RegexOptions.CultureInvariant)).IsMatch(lowerName))
					return i;
			}
			return null;
		}

		public static Severity Weak(Severity s)
		{
			return (Severity)Math.Max(1, (int)(s - 1));
		}

		[return: TupleElementNames(new string[] { "Entry", "Sev", "Why" })]
		public ValueTuple<SigEntry, Severity, string>? MatchName(string nameNoExt, bool weak = true)
		{
			string i = nameNoExt.ToLowerInvariant();
			ValueTuple<SigEntry, Severity, string>? best = null;
			SigEntry[] entries = Entries;
			foreach (SigEntry e in entries)
			{
				string hit = NameHit(e, i);
				if (hit != null)
				{
					Severity sev = (weak ? Weak(e.Severity) : ((Severity)Math.Min(2, (int)e.Severity)));
					if (!best.HasValue || sev > best.Value.Item2)
						best = new ValueTuple<SigEntry, Severity, string>(e, sev, "name contains \"" + hit + "\"");
				}
			}
			return best;
		}

		public static Signatures Parse(string json)
		{
			return JsonSerializer.Deserialize<Signatures>(json, Opts);
		}

		public static Signatures LoadEmbedded()
		{
			Assembly executingAssembly = Assembly.GetExecutingAssembly();
			string res = executingAssembly.GetManifestResourceNames().Single((string n) => n.EndsWith("signatures.json"));
			using (StreamReader r = new StreamReader(executingAssembly.GetManifestResourceStream(res)))
				return Parse(r.ReadToEnd());
		}

		private Signatures(Signatures original)
		{
			Version = original.Version;
			Entries = original.Entries;
		}

	}
	public sealed class SignaturesModule : IScanModule
	{
		[StructLayout(LayoutKind.Auto)]
		private struct Closure9_0
		{
			public ValueTuple<SigEntry, Severity, string>? best;
		}

		private Signatures _sigs;

		private IEnumerable<string> _extraDirs;

		private static readonly string[] Ext = new string[8] { ".jar", ".zip", ".exe", ".dll", ".rar", ".7z", ".disabled", ".off" };

		private static readonly System.IO.EnumerationOptions Rec = new System.IO.EnumerationOptions
		{
			RecurseSubdirectories = true,
			MaxRecursionDepth = 3,
			IgnoreInaccessible = true,
			AttributesToSkip = FileAttributes.ReparsePoint
		};

		public string Name
		{
			get
			{
				return "Cheat signatures";
			}
		}

		public SignaturesModule(Signatures sigs, IEnumerable<string> extraDirs = null)
		{
			_sigs = sigs;
			_extraDirs = extraDirs;
		}

		public IEnumerable<Finding> Run(ScanContext ctx)
		{
			HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
			IEnumerable<ValueTuple<string, bool>> roots = ctx.GameDirs.SelectMany((GameDir g) => new string[2]
			{
				Path.Combine(g.Path, "mods"),
				Path.Combine(g.Path, "versions")
			}).Select((string r) => new ValueTuple<string, bool>(r, false)).Concat((_extraDirs ?? Array.Empty<string>()).Select((string r) => new ValueTuple<string, bool>(r, true)));
			foreach (var item in roots.Where((ValueTuple<string, bool> x) => Directory.Exists(x.Item1)))
			{
				string root = item.Item1;
				bool isExtra = item.Item2;
				foreach (string d in Safe(() => Directory.EnumerateDirectories(root, "*", Rec)))
				{
					ValueTuple<SigEntry, Severity, string>? valueTuple = Match(d, null, null);
					if (valueTuple.HasValue)
					{
						ValueTuple<SigEntry, Severity, string> i = valueTuple.GetValueOrDefault();
						if (seen.Add(d))
							yield return Make(i, d, Directory.GetLastWriteTime(d), null);
					}
				}
				foreach (string f2 in Safe(() => Directory.EnumerateFiles(root, "*", Rec)).Where((string f) => Ext.Contains(Path.GetExtension(f).ToLowerInvariant())))
				{
					if (seen.Add(f2))
					{
						Finding finding = Inspect(f2, isExtra);
						if ((object)finding != null)
							yield return finding;
					}
				}
			}
		}

		private Finding Inspect(string file, bool listUnknownJar)
		{
			bool flag;
			switch (Path.GetExtension(file).ToLowerInvariant())
			{
			case ".jar":
			case ".zip":
			case ".disabled":
			case ".off":
				flag = true;
				break;
			default:
				flag = false;
				break;
			}
			string[] jar = (flag ? ListEntries(file) : null);
			ValueTuple<SigEntry, Severity, string>? i = Match(file, jar, null);
			if (!i.HasValue && _sigs.Entries.Any(delegate(SigEntry e)
			{
				string[] sha = e.Sha256;
				return sha != null && sha.Length > 0;
			}))
				i = Match(file, jar, Sha(file));
			if (!i.HasValue)
			{
				if (!listUnknownJar || ModrinthApp.Owns(file) || !file.EndsWith(".jar", StringComparison.OrdinalIgnoreCase))
					return null;
				return new Finding(Name, Severity.Info, ".jar not in signature list (Downloads/Desktop/Temp)", file + " \u2014 " + Size(file) + " \u2014 sha256 " + Sha(file), File.GetLastWriteTime(file), "jar");
			}
			return Make(i.Value, file, File.GetLastWriteTime(file), Sha(file));
		}

		[return: TupleElementNames(new string[] { "Entry", "Sev", "Why" })]
		private ValueTuple<SigEntry, Severity, string>? Match(string path, string[] entries, string sha)
		{
			Closure9_0 _c__DisplayClass9_ = default(Closure9_0);
			_c__DisplayClass9_.best = null;
			string name = Path.GetFileNameWithoutExtension(path).ToLowerInvariant();
			SigEntry[] entries2 = _sigs.Entries;
			foreach (SigEntry e in entries2)
			{
				if (sha != null)
				{
					string[] sha2 = e.Sha256;
					if (sha2 != null && sha2.Contains(sha, StringComparer.OrdinalIgnoreCase))
						Match_Take_9_0(e, e.Severity, "exact file hash", ref _c__DisplayClass9_);
				}
				string[] array = e.Packages ?? Array.Empty<string>();
				foreach (string p in array)
				{
					if (entries != null && entries.Any((string x) => x.Contains(p, StringComparison.OrdinalIgnoreCase)))
					{
						Match_Take_9_0(e, e.Severity, "jar contains \"" + p + "\"", ref _c__DisplayClass9_);
						break;
					}
				}
				string i = Signatures.NameHit(e, name);
				if (i != null)
					Match_Take_9_0(e, Signatures.Weak(e.Severity), "file name contains \"" + i + "\"", ref _c__DisplayClass9_);
			}
			return _c__DisplayClass9_.best;
		}

		private Finding Make(ValueTuple<SigEntry, Severity, string> m, string path, DateTime time, string sha)
		{
			return new Finding(Name, m.Item2, m.Item1.Name + " (" + m.Item1.Category + ")", path + " \u2014 " + m.Item3 + ((sha == null) ? "" : (" \u2014 sha256 " + sha)), new DateTimeOffset(time));
		}

		private static string[] ListEntries(string file)
		{
			try
			{
				using (ZipArchive z = ZipFile.OpenRead(file))
					return z.Entries.Select((ZipArchiveEntry e) => e.FullName).ToArray();
			}
			catch
			{
				return null;
			}
		}

		internal static string Sha(string file)
		{
			try
			{
				using (FileStream fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
					return StaticCompat.ToHexString(StaticCompat.HashData(fs)).ToLowerInvariant();
			}
			catch
			{
				return null;
			}
		}

		internal static string Size(string file)
		{
			try
			{
				return string.Format("{0} KB", new FileInfo(file).Length / 1024);
			}
			catch
			{
				return "unreadable or DELETED during the scan";
			}
		}

		private static IEnumerable<string> Safe(Func<IEnumerable<string>> f)
		{
			try
			{
				return f().ToList();
			}
			catch
			{
				return Array.Empty<string>();
			}
		}

		private static void Match_Take_9_0(SigEntry e, Severity s, string why, ref Closure9_0 P_3)
		{
			if (!P_3.best.HasValue || s > P_3.best.Value.Item2)
				P_3.best = new ValueTuple<SigEntry, Severity, string>(e, s, why);
		}
	}
	public sealed class GameHandlesModule : IScanModule
	{
		private Signatures _sigs;

		private const uint VmWrite = 32u;

		private const uint VmOperation = 8u;

		private const uint CreateThread = 2u;

		private const uint VmRead = 16u;

		private static readonly Regex Interpreter = new Regex("^(powershell|pwsh|python[\\w.]*|javaw?|cmd|wscript|cscript|mshta|rundll32|node|autohotkey\\w*)$", RegexOptions.IgnoreCase);

		public string Name
		{
			get
			{
				return "Programs touching the game";
			}
		}

		public GameHandlesModule(Signatures sigs)
		{
			_sigs = sigs;
		}

		[DllImport("ntdll.dll")]
		private static extern int NtQuerySystemInformation(int cls, IntPtr buf, int len, out int need);

		[DllImport("kernel32.dll")]
		private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);

		[DllImport("kernel32.dll")]
		private static extern bool DuplicateHandle(SafeProcessHandle src, IntPtr h, IntPtr dst, out IntPtr dup, uint access, bool inherit, uint opt);

		[DllImport("kernel32.dll")]
		private static extern int GetProcessId(IntPtr h);

		[DllImport("kernel32.dll")]
		private static extern bool CloseHandle(IntPtr h);

		[return: TupleElementNames(new string[] { "Openers", "Unreadable" })]
		public unsafe static ValueTuple<Dictionary<int, uint>, int> Openers(int target)
		{
			Dictionary<int, uint> res = new Dictionary<int, uint>();
			int unreadable = 0;
			using (Process self = Process.GetCurrentProcess())
			{
				IntPtr own = self.Handle;
				int len = 4194304;
				IntPtr buf = Marshal.AllocHGlobal(len);
				try
				{
					int st;
					int need;
					while ((st = NtQuerySystemInformation(64, buf, len, out need)) == -1073741820 && len < 536870912)
					{
						Marshal.FreeHGlobal(buf);
						buf = IntPtr.Zero;
						len = Math.Max(need, len) + 1048576;
						buf = Marshal.AllocHGlobal(len);
					}
					if (st != 0)
						throw new Win32Exception(string.Format("handle list refused (0x{0:X})", st));
					long count = Marshal.ReadInt64(buf);
					int type = -1;
					for (long j = 0L; j < count; j++)
					{
						if (type >= 0)
							break;
						IntPtr e2 = (IntPtr)(void*)((long)buf + (long)(IntPtr)(void*)(16 + j * 40));
						if (Marshal.ReadInt64(e2, 8) == self.Id && Marshal.ReadInt64(e2, 16) == own.ToInt64())
							type = (ushort)Marshal.ReadInt16(e2, 30);
					}
					if (type < 0)
						throw new Win32Exception("process handle type not found");
					Dictionary<int, SafeProcessHandle> owners = new Dictionary<int, SafeProcessHandle>();
					try
					{
						for (long i = 0L; i < count; i++)
						{
							IntPtr e = (IntPtr)(void*)((long)buf + (long)(IntPtr)(void*)(16 + i * 40));
							int pid = (int)Marshal.ReadInt64(e, 8);
							uint access = (uint)Marshal.ReadInt32(e, 24);
							if ((ushort)Marshal.ReadInt16(e, 30) != type || pid == self.Id || pid == target || pid <= 4 || (access & 0x3A) == 0)
								continue;
							SafeProcessHandle o;
							if (!owners.TryGetValue(pid, out o))
							{
								o = (owners[pid] = OpenProcess(64u, false, pid));
								if (o.IsInvalid)
									unreadable++;
							}
							IntPtr d;
							if (o.IsInvalid || !DuplicateHandle(o, (IntPtr)Marshal.ReadInt64(e, 16), new IntPtr(-1), out d, 4096u, false, 0u))
								continue;
							try
							{
								if (GetProcessId(d) == target)
									res[pid] = res.GetValueOrDefault(pid) | access;
							}
							finally
							{
								CloseHandle(d);
							}
						}
					}
					finally
					{
						foreach (SafeProcessHandle value in owners.Values)
						{
							value.Dispose();
						}
					}
				}
				finally
				{
					Marshal.FreeHGlobal(buf);
				}
				return new ValueTuple<Dictionary<int, uint>, int>(res, unreadable);
			}
		}

		public IEnumerable<Finding> Run(ScanContext ctx)
		{
			List<Process> games = Process.GetProcesses().Where(delegate(Process p)
			{
				string text = p.ProcessName.ToLowerInvariant();
				return ((text == "java" || text == "javaw") ? true : false) && MinecraftProcessModule.IsGame(ProcessInfo.CommandLine(p.Id) ?? "");
			}).ToList();
			if (games.Count == 0)
			{
				yield return new Finding(Name, Severity.Info, "Minecraft is not running", "Start the game and rerun: programs that read or modify it cannot be seen otherwise.");
				yield break;
			}
			string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows) + "\\";
			foreach (Process g in games)
			{
				string err = null;
				Dictionary<int, uint> openers;
				int unreadable;
				try
				{
					ValueTuple<Dictionary<int, uint>, int> valueTuple = Openers(g.Id);
					openers = valueTuple.Item1;
					unreadable = valueTuple.Item2;
				}
				catch (Exception ex)
				{
					openers = new Dictionary<int, uint>();
					unreadable = 0;
					err = ex.Message;
				}
				if (err != null)
				{
					yield return Forensics.Skipped(Name, err);
					continue;
				}
				int parent = ProcessInfo.Parent(g.Id);
				foreach (KeyValuePair<int, uint> item in openers)
				{
					int k;
					uint v;
					item.Deconstruct(out k, out v);
					int pid = k;
					uint access = v;
					string name = string.Format("PID {0}", pid);
					string path = null;
					try
					{
						using (Process process = Process.GetProcessById(pid))
						{
							name = process.ProcessName;
							ProcessModule mainModule = process.MainModule;
							path = ((mainModule != null) ? mainModule.FileName : null);
						}
					}
					catch
					{
					}
					bool write = (access & 0x2A) != 0;
					bool script = Interpreter.IsMatch(name);
					string signer = ((path == null || script) ? null : Authenticode.Signer(path));
					bool system = path != null && !script && path.StartsWith(windows, StringComparison.OrdinalIgnoreCase);
					Severity sev = (_sigs.MatchName(name, false).HasValue ? Severity.Medium : ((!system && signer == null && (pid != parent || script)) ? ((path == null) ? Severity.Low : Severity.Medium) : Severity.Info));
					yield return new Finding(Name, sev, (write ? "Can MODIFY" : "READS") + " Minecraft: " + name, string.Format("PID {0} {1} \u2014 rights 0x{2:X} on the game (PID {3}) \u2014 {4}{5}{6}", pid, path ?? "(path unreadable)", access, g.Id, (pid == parent) ? "started the game (launcher), " : "", system ? "Windows program" : ((signer != null) ? ("signed " + signer) : "NOT signed or a script host"), script ? (" \u2014 " + ProcessInfo.CommandLine(pid)) : ""), null, "process");
				}
				yield return new Finding(Name, Severity.Info, string.Format("Handles on the game checked (PID {0})", g.Id), string.Format("{0} program(s) can read or write it{1}", openers.Count, (unreadable > 0) ? string.Format(", {0} protected program(s) not verifiable", unreadable) : ""));
			}
		}
	}
	public sealed class SystemTracesModule : IScanModule
	{
		[StructLayout(LayoutKind.Auto)]
		private struct Closure13_0
		{
			public XDocument x;
		}

		private Signatures _sigs;

		public string Name
		{
			get
			{
				return "System traces";
			}
		}

		public SystemTracesModule(Signatures sigs)
		{
			_sigs = sigs;
		}

		[DllImport("ntdll.dll")]
		private static extern int RtlGetCompressionWorkSpaceSize(ushort fmt, out uint size, out uint frag);

		[DllImport("ntdll.dll")]
		private static extern int RtlDecompressBufferEx(ushort fmt, byte[] dst, int dstLen, byte[] src, int srcLen, out int final, byte[] work);

		[DllImport("dnsapi.dll")]
		private static extern bool DnsGetCacheDataTable(out IntPtr table);

		[DllImport("dnsapi.dll")]
		private static extern void DnsFree(IntPtr p, int type);

		public IEnumerable<Finding> Run(ScanContext ctx)
		{
			Func<IEnumerable<Finding>>[] array = new Func<IEnumerable<Finding>>[4] { JavaPrefetch, JvmOptions, Defender, Dns };
			foreach (Func<IEnumerable<Finding>> part in array)
			{
				List<Finding> i = new List<Finding>();
				try
				{
					foreach (Finding f in part())
					{
						i.Add(f);
					}
				}
				catch (Exception e)
				{
					i.Add(Forensics.Skipped(part.Method.Name, e.Message));
				}
				foreach (Finding item in i)
				{
					yield return item;
				}
			}
		}

		public static byte[] Unpack(byte[] b)
		{
			if (b.Length < 8 || b[0] != 77 || b[1] != 65 || b[2] != 77)
				return b;
			int size = BitConverter.ToInt32(b, 4);
			int start = (((b[3] & 0x80u) != 0) ? 12 : 8);
			bool flag = ((size <= 0 || size > 67108864) ? true : false);
			uint ws;
			uint frag;
			if (flag || RtlGetCompressionWorkSpaceSize(4, out ws, out frag) != 0)
				return null;
			byte[] o = new byte[size];
			int final;
			if (RtlDecompressBufferEx(4, o, size, ArrayRange.GetSubArray(b, Range.StartAt(start)), b.Length - start, out final, new byte[ws]) != 0)
				return null;
			return o;
		}

		public static IEnumerable<string> JarsIn(byte[] pf)
		{
			return System.Text.RegularExpressions.Regex.Matches(Encoding.Unicode.GetString(pf), "\\\\[^\\0:*?\"<>|]{3,400}?\\.JAR(?=\\0)", RegexOptions.IgnoreCase).Select((Match m) => m.Value).Distinct(StringComparer.OrdinalIgnoreCase);
		}

		private IEnumerable<Finding> JavaPrefetch()
		{
			HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
			foreach (string f in Directory.EnumerateFiles("C:\\Windows\\Prefetch", "JAVA*.pf"))
			{
				byte[] b = Unpack(File.ReadAllBytes(f));
				if (b == null)
					continue;
				foreach (string jar in JarsIn(b))
				{
					string p = System.Text.RegularExpressions.Regex.Replace(jar, "^\\\\(VOLUME\\{[^}]+\\}|DEVICE\\\\HARDDISKVOLUME\\d+)", "", RegexOptions.IgnoreCase);
					if (!seen.Add(p))
						continue;
					ValueTuple<SigEntry, Severity, string>? hit = _sigs.MatchName(Path.GetFileNameWithoutExtension(p), false);
					bool user = System.Text.RegularExpressions.Regex.IsMatch(p, "\\\\(DOWNLOADS|DESKTOP|DOCUMENTS|TEMP|\\$RECYCLE\\.BIN)\\\\", RegexOptions.IgnoreCase);
					if (hit.HasValue || (user && !ModrinthApp.Owns(p)))
					{
						bool gone = !DriveInfo.GetDrives().Where((DriveInfo d) => d.IsReady).Any((DriveInfo d) => File.Exists(d.Name.TrimEnd('\\') + p));
						yield return new Finding(Name, hit.HasValue ? hit.GetValueOrDefault().Item2 : ((!gone) ? Severity.Low : Severity.Medium), "Java ran a jar from a user folder: " + Path.GetFileName(p) + (gone ? " (DELETED since)" : ""), p + " \u2014 from " + Path.GetFileName(f) + ((!hit.HasValue) ? "" : (" \u2014 " + hit.GetValueOrDefault().Item1.Name)), File.GetLastWriteTime(f), "trace");
					}
				}
			}
		}

		private IEnumerable<Finding> JvmOptions()
		{
			ValueTuple<RegistryKey, string>[] array = new ValueTuple<RegistryKey, string>[2]
			{
				new ValueTuple<RegistryKey, string>(Registry.CurrentUser, "Environment"),
				new ValueTuple<RegistryKey, string>(Registry.LocalMachine, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment")
			};
			for (int k = 0; k < array.Length; k++)
			{
				ValueTuple<RegistryKey, string> valueTuple = array[k];
				RegistryKey hive = valueTuple.Item1;
				string path = valueTuple.Item2;
				using (RegistryKey i = hive.OpenSubKey(path))
				{
					string[] array2 = new string[3] { "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS" };
					foreach (string j in array2)
					{
						string v = ((i != null) ? i.GetValue(j) : null) as string;
						if (v != null && v.Length > 0)
							yield return new Finding(Name, (!System.Text.RegularExpressions.Regex.IsMatch(v, "-javaagent|-agentpath|-agentlib|addMods|bootclasspath")) ? Severity.Low : Severity.Medium, "Global Java option " + j, v + " \u2014 applied to every Java program, Minecraft included");
					}
				}
			}
		}

		private IEnumerable<Finding> Defender()
		{
			string[] array = new string[3] { "Paths", "Processes", "Extensions" };
			foreach (string kind in array)
			{
				RegistryKey i = null;
				bool denied = false;
				try
				{
					i = Registry.LocalMachine.OpenSubKey("SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\" + kind);
				}
				catch
				{
					denied = true;
				}
				if (denied)
				{
					yield return Forensics.Skipped("Defender exclusions", "access denied, run as administrator");
					break;
				}
				using (i)
				{
					string[] array2 = ((i != null) ? i.GetValueNames() : null) ?? Array.Empty<string>();
					foreach (string v in array2)
					{
						string name = Name;
						ValueTuple<SigEntry, Severity, string>? valueTuple = _sigs.MatchName(Path.GetFileNameWithoutExtension(v), false);
						yield return new Finding(name, valueTuple.HasValue ? valueTuple.GetValueOrDefault().Item2 : ((!v.TrimStart('.').Equals("jar", StringComparison.OrdinalIgnoreCase)) ? Severity.Low : Severity.Medium), "Antivirus exclusion: " + v, "Defender does not scan it (" + kind + "). Cheat loaders ask for this: ask the player why.");
					}
				}
			}
			EventLogQuery q = new EventLogQuery("Microsoft-Windows-Windows Defender/Operational", PathType.LogName, "*[System[(EventID=1116) and TimeCreated[timediff(@SystemTime) <= 2592000000]]]");
			using (EventLogReader rd = new EventLogReader(q))
			{
				HashSet<string> seen = new HashSet<string>();
				Closure13_0 _c__DisplayClass13_ = default(Closure13_0);
				for (EventRecord e = rd.ReadEvent(); e != null; e = rd.ReadEvent())
				{
					using (e)
					{
						_c__DisplayClass13_.x = XDocument.Parse(e.ToXml());
						string threat = Defender_D_13_0("Threat Name", ref _c__DisplayClass13_);
						string path = Defender_D_13_0("Path", ref _c__DisplayClass13_);
						if (seen.Add(threat + path))
						{
							string name2 = Name;
							int severity = (_sigs.MatchName(Path.GetFileNameWithoutExtension(path)).HasValue ? 2 : ((!path.Contains(".jar", StringComparison.OrdinalIgnoreCase)) ? 1 : 2));
							string title = "Defender detected: " + threat;
							DateTime? timeCreated = e.TimeCreated;
							DateTimeOffset? time;
							if (timeCreated.HasValue)
							{
								DateTime t = timeCreated.GetValueOrDefault();
								time = new DateTimeOffset(t);
							}
							else
								time = null;
							yield return new Finding(name2, (Severity)severity, title, path, time, "defender");
						}
					}
				}
			}
		}

		private IEnumerable<Finding> Dns()
		{
			HashSet<string> hits = new HashSet<string>();
			IntPtr p;
			if (!DnsGetCacheDataTable(out p))
				yield break;
			while (p != IntPtr.Zero)
			{
				IntPtr intPtr = Marshal.ReadIntPtr(p);
				IntPtr name = Marshal.ReadIntPtr(p, IntPtr.Size);
				if (name != IntPtr.Zero)
				{
					string d2 = KnownCheats.Domain(Marshal.PtrToStringUni(name) ?? "");
					if (d2 != null)
						hits.Add(d2);
					DnsFree(name, 0);
				}
				DnsFree(p, 0);
				p = intPtr;
			}
			foreach (string d in hits)
			{
				yield return new Finding(Name, Severity.Medium, "Cheat site contacted recently: " + d, "In the Windows DNS cache: a program or the browser contacted it since the last restart. Not proof of use by itself.");
			}
		}

		private static string Defender_D_13_0(string n, ref Closure13_0 P_1)
		{
			XElement xElement = P_1.x.Descendants().FirstOrDefault((XElement d) => d.Name.LocalName == "Data" && (string)d.Attribute("Name") == n);
			return ((xElement != null) ? xElement.Value : null) ?? "";
		}
	}
	public sealed class UsnModule : IScanModule
	{
		private Signatures _sigs;

		private string _drive;

		private const uint Create = 256u;

		private const uint Delete = 512u;

		private const uint RenameOld = 4096u;

		private static readonly string[] Ext = new string[7] { ".jar", ".exe", ".dll", ".zip", ".rar", ".7z", ".bat" };

		public string Name
		{
			get
			{
				return "USN Journal";
			}
		}

		public UsnModule(Signatures sigs, string drive = "C")
		{
			_sigs = sigs;
			_drive = drive;
		}

		[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
		private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);

		[DllImport("kernel32.dll", SetLastError = true)]
		private static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, int inSize, byte[] outBuf, int outSize, out int ret, IntPtr ov);

		public IEnumerable<Finding> Run(ScanContext ctx)
		{
			using (SafeFileHandle h = CreateFileW("\\\\.\\" + _drive + ":", 2147483648u, 3u, IntPtr.Zero, 3u, 0u, IntPtr.Zero))
			{
				if (h.IsInvalid)
				{
					yield return Forensics.Skipped("USN Journal", "access denied, run as administrator");
					yield break;
				}
				byte[] info = new byte[56];
				int ret;
				if (!DeviceIoControl(h, 590068u, Array.Empty<byte>(), 0, info, info.Length, out ret, IntPtr.Zero))
				{
					yield return Forensics.Skipped("USN Journal", "journal not available on this drive");
					yield break;
				}
				long id = BitConverter.ToInt64(info, 0);
				long start = BitConverter.ToInt64(info, 8);
				long end = BitConverter.ToInt64(info, 16);
				HashSet<string> seen = new HashSet<string>();
				byte[] buf = new byte[1048576];
				while (start < end)
				{
					byte[] req = new byte[40];
					BitConverter.GetBytes(start).CopyTo(req, 0);
					BitConverter.GetBytes(uint.MaxValue).CopyTo(req, 8);
					BitConverter.GetBytes(id).CopyTo(req, 32);
					int got;
					if (!DeviceIoControl(h, 590011u, req, req.Length, buf, buf.Length, out got, IntPtr.Zero) || got <= 8)
						break;
					start = BitConverter.ToInt64(buf, 0);
					foreach (var item in ParseRecords(buf, got))
					{
						string name = item.Item1;
						uint reason = item.Item2;
						DateTimeOffset time = item.Item3;
						if ((reason & 0x1300) == 0 || !Ext.Any((string x) => name.EndsWith(x, StringComparison.OrdinalIgnoreCase)))
							continue;
						string what = (((reason & 0x200u) != 0) ? "deleted" : (((reason & 0x1000u) != 0) ? "renamed (old name)" : "created"));
						ValueTuple<SigEntry, Severity, string>? valueTuple = _sigs.MatchName(Path.GetFileNameWithoutExtension(name));
						if (valueTuple.HasValue)
						{
							ValueTuple<SigEntry, Severity, string> i = valueTuple.GetValueOrDefault();
							if (seen.Add(string.Format("{0}|{1}|{2:yyyyMMddHHmm}", name, what, time)))
								yield return new Finding("Windows forensics", i.Item2, "Trace of " + i.Item1.Name + " (USN: " + what + ")", name + " \u2014 " + i.Item3, time, "trace");
						}
						else if (name.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) && !ModrinthApp.Owns(name) && (reason & 0x1200u) != 0 && seen.Add(name + "|" + what))
						{
							yield return new Finding("Windows forensics", Severity.Info, ".jar not in signature list (USN: " + what + ")", name, time, "jar");
						}
					}
				}
			}
		}

		[return: TupleElementNames(new string[] { "Name", "Reason", "Time" })]
		public static IEnumerable<ValueTuple<string, uint, DateTimeOffset>> ParseRecords(byte[] b, int length)
		{
			int len;
			for (int o = 8; o + 60 <= length; o += len)
			{
				len = BitConverter.ToInt32(b, o);
				if (len <= 0 || o + len > length)
					break;
				if (BitConverter.ToUInt16(b, o + 4) == 2)
				{
					string name = Encoding.Unicode.GetString(b, o + BitConverter.ToUInt16(b, o + 58), BitConverter.ToUInt16(b, o + 56));
					DateTimeOffset? dateTimeOffset = Forensics.FileTime(BitConverter.ToInt64(b, o + 32));
					if (dateTimeOffset.HasValue)
					{
						DateTimeOffset t = dateTimeOffset.GetValueOrDefault();
						yield return new ValueTuple<string, uint, DateTimeOffset>(name, BitConverter.ToUInt32(b, o + 40), t);
					}
				}
			}
		}
	}
}
'@

# Salon Discord du staff ou part le rapport. Un webhook.txt a cote du script passe avant. Visible par tous : s'il est spamme ou supprime, en creer un autre et le changer ici.
$webhook = 'https://discord.com/api/webhooks/1583087775412920441/as4ERqYCprTA9x9H5yHlDuiUiKOEdiATX9xd-N8PgeAGOp8f-irPzP2Mo3k5M567SsqV'

# --- lancement ---
$script = $PSCommandPath
$url = 'https://raw.githubusercontent.com/HeatzyV2/ElysiaSS/main/ElysiaSS.ps1'
# Lance par "irm ... | iex", il n'y a pas de fichier : la fenetre administrateur refait la meme commande.
$args5 = '-NoProfile -ExecutionPolicy Bypass -STA ' + $(if ($script) { "-File `"$script`" -Eleve" } else { "-Command `"irm $url | iex`"" })
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$bon = $PSVersionTable.PSEdition -ne 'Core' -and [Environment]::Is64BitProcess -and [Threading.Thread]::CurrentThread.ApartmentState -eq 'STA'

# Comme l'exe, demande les droits administrateur (Prefetch, journal USN, memoire du jeu). Relance aussi PowerShell 7 ou 32 bits dans Windows PowerShell 64 bits.
if (!$Eleve -and !($admin -and $bon)) {
    $dossier = if ([Environment]::Is64BitProcess) { 'System32' } else { 'Sysnative' }
    $ps = "$env:SystemRoot\$dossier\WindowsPowerShell\v1.0\powershell.exe"
    try { Start-Process $ps -Verb RunAs -ArgumentList $args5; return }
    catch {
        Write-Host 'Droits administrateur refuses : analyse partielle.'
        if (!$bon) { Start-Process $ps -ArgumentList $args5; return }
    }
}
if (!$bon) { throw 'Ouvre "Windows PowerShell" (64 bits) et relance ce script.' }

Write-Host "Elysia SS : preparation (quelques secondes). Garde cette fenetre ouverte pendant le controle."
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('elysiass-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($tmp)
try {
    $wpf = [Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory() + 'WPF\'
    $options = New-Object CodeDom.Compiler.CompilerParameters
    $options.GenerateInMemory = $true
    $options.CompilerOptions = '/optimize+ /unsafe'
    $options.TempFiles = New-Object CodeDom.Compiler.TempFileCollection $tmp, $false
    foreach ($r in 'System', 'System.Core', 'System.Xml', 'System.Xml.Linq', 'System.Management', 'System.Net.Http', 'System.Web.Extensions', 'System.IO.Compression', 'System.Xaml') { [void]$options.ReferencedAssemblies.Add("$r.dll") }
    foreach ($r in 'WindowsBase', 'PresentationCore', 'PresentationFramework') { [void]$options.ReferencedAssemblies.Add("$wpf$r.dll") }
    foreach ($d in @{ 'signatures.json' = $signatures; 'cheat-hashes.txt' = $empreintes; 'ui.xaml' = $fenetre; 'webhook.txt' = $webhook }.GetEnumerator()) {
        [IO.File]::WriteAllText("$tmp\$($d.Key)", $d.Value)
        [void]$options.EmbeddedResources.Add("$tmp\$($d.Key)")
    }
    Add-Type -TypeDefinition $moteur -CompilerParameters $options
}
finally { [IO.Directory]::Delete($tmp, $true) }

$ici = if ($script) { Split-Path $script } else { (Get-Location).Path }
[SsTool.App.Launcher]::Run($ici, $args5)

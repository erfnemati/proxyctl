-- The classic v2rayN guiNDB.db columns, before the JSON columns (ProtoExtra, TransportExtra)
-- and the Username/Password columns were added. Reconstructed from the newer layout by leaving
-- those out; schema only.
CREATE TABLE "ProfileExItem" (
"IndexId" varchar primary key not null ,
"Delay" integer ,
"Speed" float ,
"Sort" integer ,
"Message" varchar );

CREATE TABLE "ProfileItem" (
"IndexId" varchar primary key not null ,
"ConfigType" integer ,
"ConfigVersion" integer ,
"Address" varchar ,
"Port" integer ,
"Ports" varchar ,
"Id" varchar ,
"AlterId" integer ,
"Security" varchar ,
"Network" varchar ,
"Remarks" varchar ,
"HeaderType" varchar ,
"RequestHost" varchar ,
"Path" varchar ,
"StreamSecurity" varchar ,
"AllowInsecure" varchar ,
"Subid" varchar ,
"IsSub" integer ,
"Flow" varchar ,
"Sni" varchar ,
"Alpn" varchar ,
"CoreType" integer ,
"PreSocksPort" integer ,
"Fingerprint" varchar ,
"DisplayLog" integer ,
"PublicKey" varchar ,
"ShortId" varchar ,
"SpiderX" varchar ,
"Extra" varchar );

CREATE TABLE "SubItem" (
"Id" varchar primary key not null ,
"Remarks" varchar ,
"Url" varchar ,
"MoreUrl" varchar ,
"Enabled" integer ,
"UserAgent" varchar ,
"Sort" integer ,
"Filter" varchar ,
"AutoUpdateInterval" integer ,
"UpdateTime" integer ,
"ConvertTarget" varchar ,
"PrevProfile" varchar ,
"NextProfile" varchar ,
"PreSocksPort" integer ,
"Memo" varchar );

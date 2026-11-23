"""Local Open XML fallback. Editable text/tables, embedded speaker notes, no external dependencies."""
from pathlib import Path
from xml.sax.saxutils import escape
import zipfile,json,re,posixpath,xml.etree.ElementTree as ET
ROOT=Path(__file__).resolve().parents[2];OUT=ROOT/'docs/defense';SLIDES=json.loads((OUT/'slides.json').read_text())
A='http://schemas.openxmlformats.org/drawingml/2006/main';P='http://schemas.openxmlformats.org/presentationml/2006/main';R='http://schemas.openxmlformats.org/officeDocument/2006/relationships';REL='http://schemas.openxmlformats.org/package/2006/relationships'
HEAD='<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
NS=f'xmlns:a="{A}" xmlns:p="{P}" xmlns:r="{R}"'
E=lambda v:escape(str(v),{'"':'&quot;'})
U=lambda v:str(round(v*9525))
def rels(rows):return HEAD+f'<Relationships xmlns="{REL}">'+''.join(f'<Relationship Id="{id}" Type="{R}/{typ}" Target="{target}"/>' for id,typ,target in rows)+'</Relationships>'
def group():return '<p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/><a:chOff x="0" y="0"/><a:chExt cx="0" cy="0"/></a:xfrm></p:grpSpPr>'
CLRM='<p:clrMap accent1="accent1" accent2="accent2" accent3="accent3" accent4="accent4" accent5="accent5" accent6="accent6" bg1="lt1" bg2="lt2" folHlink="folHlink" hlink="hlink" tx1="dk1" tx2="dk2"/>'
OVR='<p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr>'
def paras(text,size,color='101E36',bold=False):
 out=''
 for line in text.split('\n'):
  out+='<a:p><a:pPr><a:spcAft><a:spcPts val="0"/></a:spcAft></a:pPr><a:r><a:rPr lang="ru-RU" sz="'+str(int(size*75))+'" b="'+('1' if bold else '0')+'"><a:solidFill><a:srgbClr val="'+color+'"/></a:solidFill><a:latin typeface="Arial"/><a:ea typeface="Arial"/><a:cs typeface="Arial"/></a:rPr><a:t>'+E(line)+'</a:t></a:r><a:endParaRPr lang="ru-RU" sz="'+str(int(size*75))+'"/></a:p>'
 return out

def textbox(id,name,text,x,y,w,h,size,color='101E36',bold=False,placeholder=False):
 ph='<p:ph type="body" idx="1"/>' if placeholder else ''
 return f'<p:sp><p:nvSpPr><p:cNvPr id="{id}" name="{E(name)}"/><p:cNvSpPr txBox="1"/><p:nvPr>{ph}</p:nvPr></p:nvSpPr><p:spPr><a:xfrm><a:off x="{U(x)}" y="{U(y)}"/><a:ext cx="{U(w)}" cy="{U(h)}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom><a:noFill/><a:ln><a:noFill/></a:ln></p:spPr><p:txBody><a:bodyPr wrap="square" lIns="0" tIns="0" rIns="0" bIns="0" anchor="t"><a:noAutofit/></a:bodyPr><a:lstStyle/>{paras(text,size,color,bold)}</p:txBody></p:sp>'

def table(rows):
 cols=len(rows[0]);widths=[425,695] if cols==2 else [480,320,320] if cols==3 else [380,150,150,150,290]
 x=f'<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="20" name="Editable evidence table"/><p:cNvGraphicFramePr/><p:nvPr/></p:nvGraphicFramePr><p:xfrm><a:off x="{U(80)}" y="{U(190)}"/><a:ext cx="{U(1120)}" cy="{U(58*len(rows))}"/></p:xfrm><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/table"><a:tbl><a:tblPr firstRow="1" bandRow="0"/><a:tblGrid>'+''.join('<a:gridCol w="'+U(w)+'"/>' for w in widths)+'</a:tblGrid>'
 for r,row in enumerate(rows):
  x+='<a:tr h="'+U(58)+'">'
  for v in row:
   color='FFFFFF' if r==0 else '101E36';fill='101E36' if r==0 else 'FFFFFF'
   x+='<a:tc><a:txBody><a:bodyPr wrap="square"/><a:lstStyle/>'+paras(v,23,color,r==0)+'</a:txBody><a:tcPr marL="'+U(16)+'" marR="'+U(16)+'" marT="'+U(9)+'" marB="'+U(9)+'" anchor="ctr"><a:lnB w="9525"><a:solidFill><a:srgbClr val="D8E0EA"/></a:solidFill></a:lnB><a:solidFill><a:srgbClr val="'+fill+'"/></a:solidFill></a:tcPr></a:tc>'
  x+='</a:tr>'
 return x+'</a:tbl></a:graphicData></a:graphic></p:graphicFrame>'

def image():return f'<p:pic><p:nvPicPr><p:cNvPr id="30" name="Герб Республики Казахстан"/><p:cNvPicPr><a:picLocks noChangeAspect="1"/></p:cNvPicPr><p:nvPr/></p:nvPicPr><p:blipFill><a:blip r:embed="rId3"/><a:stretch><a:fillRect/></a:stretch></p:blipFill><p:spPr><a:xfrm><a:off x="{U(84)}" y="{U(65)}"/><a:ext cx="{U(115)}" cy="{U(115)}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr></p:pic>'
files={}
def put(path,xml):files[path]=(HEAD+xml if not xml.startswith('<?xml') else xml).encode()
put('_rels/.rels',rels([('rId1','officeDocument','ppt/presentation.xml')]))
put('ppt/presentation.xml',f'<p:presentation {NS}><p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="rId1"/></p:sldMasterIdLst><p:notesMasterIdLst><p:notesMasterId r:id="rId20"/></p:notesMasterIdLst><p:sldIdLst>'+''.join(f'<p:sldId id="{255+i}" r:id="rId{i+1}"/>' for i in range(1,19))+f'</p:sldIdLst><p:sldSz cx="{U(1280)}" cy="{U(720)}" type="screen16x9"/><p:notesSz cx="6858000" cy="9144000"/></p:presentation>')
put('ppt/_rels/presentation.xml.rels',rels([('rId1','slideMaster','slideMasters/slideMaster1.xml')]+[(f'rId{i+1}','slide',f'slides/slide{i}.xml') for i in range(1,19)]+[('rId20','notesMaster','notesMasters/notesMaster1.xml'),('rId21','presProps','presProps.xml')]))
put('ppt/presProps.xml',f'<p:presentationPr {NS}/>')
put('ppt/slideMasters/slideMaster1.xml',f'<p:sldMaster {NS}><p:cSld><p:spTree>{group()}</p:spTree></p:cSld>{CLRM}<p:sldLayoutIdLst><p:sldLayoutId id="2147483649" r:id="rId1"/></p:sldLayoutIdLst><p:txStyles><p:titleStyle/><p:bodyStyle/><p:otherStyle/></p:txStyles></p:sldMaster>')
put('ppt/slideMasters/_rels/slideMaster1.xml.rels',rels([('rId1','slideLayout','../slideLayouts/slideLayout1.xml'),('rId2','theme','../theme/theme1.xml')]))
put('ppt/slideLayouts/slideLayout1.xml',f'<p:sldLayout {NS} type="blank" preserve="1"><p:cSld name="Blank"><p:spTree>{group()}</p:spTree></p:cSld>{OVR}</p:sldLayout>')
put('ppt/slideLayouts/_rels/slideLayout1.xml.rels',rels([('rId1','slideMaster','../slideMasters/slideMaster1.xml')]))
colors={'dk1':'101E36','lt1':'FFFFFF','dk2':'536071','lt2':'F3F6FA','accent1':'2563EB','accent2':'0B7E8C','accent3':'E0B64B','accent4':'8B5CF6','accent5':'D14D4D','accent6':'6582A6','hlink':'2563EB','folHlink':'8B5CF6'}
solid='<a:solidFill><a:schemeClr val="phClr"/></a:solidFill>'
put('ppt/theme/theme1.xml',f'<a:theme xmlns:a="{A}" name="AFM SecureCode"><a:themeElements><a:clrScheme name="AFM">'+''.join(f'<a:{k}><a:srgbClr val="{v}"/></a:{k}>' for k,v in colors.items())+'</a:clrScheme><a:fontScheme name="Arial"><a:majorFont><a:latin typeface="Arial"/><a:ea typeface="Arial"/><a:cs typeface="Arial"/></a:majorFont><a:minorFont><a:latin typeface="Arial"/><a:ea typeface="Arial"/><a:cs typeface="Arial"/></a:minorFont></a:fontScheme><a:fmtScheme name="AFM"><a:fillStyleLst>'+solid*3+'</a:fillStyleLst><a:lnStyleLst>'+''.join('<a:ln w="'+str(w)+'" cap="flat" cmpd="sng" algn="ctr">'+solid+'<a:prstDash val="solid"/></a:ln>' for w in (9525,19050,28575))+'</a:lnStyleLst><a:effectStyleLst>'+('<a:effectStyle><a:effectLst/></a:effectStyle>'*3)+'</a:effectStyleLst><a:bgFillStyleLst>'+solid*3+'</a:bgFillStyleLst></a:fmtScheme></a:themeElements><a:objectDefaults/><a:extraClrSchemeLst/></a:theme>')
put('ppt/notesMasters/notesMaster1.xml',f'<p:notesMaster {NS}><p:cSld><p:spTree>{group()}</p:spTree></p:cSld>{CLRM}<p:notesStyle/></p:notesMaster>')
put('ppt/notesMasters/_rels/notesMaster1.xml.rels',rels([('rId1','theme','../theme/theme1.xml')]))
source_rows={}
for row in (OUT/'sources.md').read_text().splitlines():
 m=re.match(r'\| ((?:R|L)\d+) \| (.*?) \|',row)
 if m:source_rows[m[1]]=m[2]
for i,s in enumerate(SLIDES,1):
 content=group()
 if i==1:
  content+=textbox(2,'Title',s['title'],80,235,1120,105,60,bold=True)+textbox(3,'Subtitle','Проверка исходного кода в GitLab CI/CD',84,350,1100,75,32)+textbox(4,'Status','Пилотная версия\nЗащита проекта · 22 ноября 2026',84,545,1050,95,24,'606A77')+image()
 else:
  content+=textbox(2,'Title',s['title'],80,64,1120,110,44,bold=True)
  if s['table']:content+=table(s['table'])+textbox(21,'Evidence limits',s['caption'],80,600,1120,70,21,'536071')
  else:
   for n,t in enumerate(s['lines']):content+=textbox(3+n*2,'Item number',str(n+1).zfill(2),80,195+n*103,65,50,26,'1B568E')+textbox(4+n*2,'Body',t,160,190+n*103,1000,92,30)
 content+=textbox(40,'Page',str(i).zfill(2),1150,665,60,30,16,'777777')
 put(f'ppt/slides/slide{i}.xml',f'<p:sld {NS}><p:cSld name="{E(s["title"])}"><p:bg><p:bgPr><a:solidFill><a:srgbClr val="FFFFFF"/></a:solidFill><a:effectLst/></p:bgPr></p:bg><p:spTree>{content}</p:spTree></p:cSld>{OVR}</p:sld>')
 links=[('rId1','slideLayout','../slideLayouts/slideLayout1.xml'),('rId2','notesSlide',f'../notesSlides/notesSlide{i}.xml')]
 if i==1:links.append(('rId3','image','../media/emblem.png'))
 put(f'ppt/slides/_rels/slide{i}.xml.rels',rels(links))
 note=s['notes']+'\n\nИсточники:\n'+'\n'.join(r+': '+source_rows[r] for r in s['refs'])
 put(f'ppt/notesSlides/notesSlide{i}.xml',f'<p:notes {NS}><p:cSld><p:spTree>{group()}{textbox(2,"Notes",note,40,80,640,900,16,placeholder=True)}</p:spTree></p:cSld>{OVR}</p:notes>')
 put(f'ppt/notesSlides/_rels/notesSlide{i}.xml.rels',rels([('rId1','notesMaster','../notesMasters/notesMaster1.xml'),('rId2','slide',f'../slides/slide{i}.xml')]))
files['ppt/media/emblem.png']=(ROOT/'infra/defectdojo/ui/brand/kazakhstan-emblem.png').read_bytes()
CT='application/vnd.openxmlformats-officedocument.'
overrides={'ppt/presentation.xml':CT+'presentationml.presentation.main+xml','ppt/presProps.xml':CT+'presentationml.presProps+xml','ppt/slideMasters/slideMaster1.xml':CT+'presentationml.slideMaster+xml','ppt/slideLayouts/slideLayout1.xml':CT+'presentationml.slideLayout+xml','ppt/theme/theme1.xml':CT+'theme+xml','ppt/notesMasters/notesMaster1.xml':CT+'presentationml.notesMaster+xml'}
for i in range(1,19):overrides[f'ppt/slides/slide{i}.xml']=CT+'presentationml.slide+xml';overrides[f'ppt/notesSlides/notesSlide{i}.xml']=CT+'presentationml.notesSlide+xml'
put('[Content_Types].xml','<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/>'+''.join(f'<Override PartName="/{n}" ContentType="{t}"/>' for n,t in overrides.items())+'</Types>')
for n,data in files.items():
 if n.endswith(('.xml','.rels')):ET.fromstring(data)
 if n.endswith('.rels'):
  base=posixpath.dirname(n).replace('/_rels','') if n!='_rels/.rels' else ''
  for rel in ET.fromstring(data):
   target=posixpath.normpath(posixpath.join(base,rel.attrib['Target']))
   assert target in files,(n,target)
with zipfile.ZipFile(OUT/'AFM_SecureCode_defense.pptx','w',zipfile.ZIP_DEFLATED) as z:
 for n,d in files.items():z.writestr(n,d)
print('PPTX:',len(SLIDES),'slides,',len(SLIDES),'notes,',sum(bool(s['table']) for s in SLIDES),'editable tables; all XML and relationships checked')

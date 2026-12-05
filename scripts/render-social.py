"""Regenerate the optional raster social card (Pillow required; no app dependency).
Use --font with an installed bold TrueType font on your platform.
The main identity remains SVG; this PNG is for social clients that do not render SVG.
"""
from pathlib import Path
import argparse
from PIL import Image, ImageDraw, ImageFont
parser=argparse.ArgumentParser();parser.add_argument('--font',required=True);args=parser.parse_args()
scale=2
im=Image.new('RGB',(2400,1260),'#0B1220');d=ImageDraw.Draw(im)
def line(points,fill,width):d.line([(int(x*scale),int(y*scale)) for x,y in points],fill=fill,width=width*scale,joint='curve')
def text(x,y,value,size,color):d.text((x*scale,y*scale),value,font=ImageFont.truetype(args.font,size*scale),fill=color)
pts=[(32,5),(55,14),(55,31),(53,40),(45,50),(32,59),(19,50),(11,40),(9,31),(9,14)]
def transform(points):return [(78+x*1.25,62+y*1.25) for x,y in points]
d.polygon([(int(x*scale),int(y*scale)) for x,y in transform(pts)],fill='#226B56')
for p in [[(25,21),(15,31),(25,41)],[(39,21),(49,31),(39,41)]]:line(transform(p),'#FFFFFF',5)
line(transform([(28,44),(33,49),(44,37)]),'#34D399',5)
text(180,76,'CODEGUARD',38,'#F1F5F3');text(80,205,'Your code. Your machine.',68,'#F1F5F3');text(80,290,'Your AI reviewer.',68,'#34D399');text(80,422,'LOCAL AI CODE REVIEW & SECURITY LINTER',26,'#B9C9C3');line([(0,540),(1200,540)],'#226B56',2);text(80,562,'Private analysis. Clear evidence. Changes you approve.',22,'#B9C9C3')
im.resize((1200,630),Image.Resampling.LANCZOS).save(Path(__file__).resolve().parents[1]/'frontend/brand/codeguard-og-image.png')

from app.core.config import PROJECT_ROOT,settings
from app.services.ml import ROOT
from app.services.ingest import stream
import sys
sys.path.insert(0,str(PROJECT_ROOT/'mission/probes'))
import public_data

def replay(db,lot,actor='operator'):
    if settings.workspace!='lab':raise ValueError('Base laboratoire requise')
    data=public_data.read_records(lot,ROOT/'public')
    return stream(db,iter(data),'public_replay',actor,public_data.SOURCES[lot][1],'ArielCyber · '+lot)

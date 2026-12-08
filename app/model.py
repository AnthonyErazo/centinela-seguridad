"""Gaussian Naive Bayes educativo, sin dependencias. Datos SINTETICOS."""
import math
import random
import csv
from pathlib import Path

FEATURES = ['solicitudes_60s', 'fallos_60s', 'rutas_sensibles_60s']

def dataset(seed, n=240):
    rng = random.Random(seed)
    rows = []
    for i in range(n):
        label = i % 2
        requests = max(1, round(rng.gauss(22 if label else 9, 8 if label else 5)))
        failures = min(requests, max(0, round(rng.gauss(12 if label else 2, 5 if label else 2))))
        sensitive = min(requests, max(0, round(rng.gauss(5 if label else 1, 3 if label else 1))))
        rows.append(([requests, failures, sensitive], label))
    rng.shuffle(rows)
    return rows

class GaussianNB:
    def fit(self, rows):
        self.params = []
        for label in (0, 1):
            xs = [x for x,y in rows if y == label]
            means = [sum(x[j] for x in xs)/len(xs) for j in range(3)]
            variances = [max(1e-6, sum((x[j]-means[j])**2 for x in xs)/len(xs)) for j in range(3)]
            self.params.append({'prior': len(xs)/len(rows), 'means': means, 'variances': variances})
        return self

    def score(self, x):
        scores = []
        for p in self.params:
            scores.append(math.log(p['prior']) + sum(-.5*math.log(2*math.pi*v)-(a-m)**2/(2*v) for a,m,v in zip(x,p['means'],p['variances'])))
        delta = max(-700, min(700, scores[0]-scores[1]))
        return 1/(1+math.exp(delta))

def metrics(rows, predict):
    tp = fp = tn = fn = 0
    for x,y in rows:
        p = bool(predict(x))
        tp += int(p and y == 1); fp += int(p and y == 0)
        tn += int(not p and y == 0); fn += int(not p and y == 1)
    precision = tp/(tp+fp) if tp+fp else 0
    recall = tp/(tp+fn) if tp+fn else 0
    return dict(tp=tp,fp=fp,tn=tn,fn=fn,precision=precision,recall=recall,
                f1=2*precision*recall/(precision+recall) if precision+recall else 0,
                accuracy=(tp+tn)/len(rows), n=len(rows))

def train(output):
    output = Path(output); output.mkdir(parents=True, exist_ok=True)
    training, testing = dataset(42,240), dataset(2026,120)
    model = GaussianNB().fit(training)
    for name,rows in [('train',training),('test',testing)]:
        with (output/f'{name}_sintetico.csv').open('w',newline='',encoding='utf-8') as f:
            writer=csv.writer(f); writer.writerow(FEATURES+['incidente'])
            writer.writerows([*x,y] for x,y in rows)
    result = {'tipo':'Datos sintéticos; no valida rendimiento en producción',
              'semilla_train':42,'semilla_test':2026,'n_train':240,'umbral':.90,
              'modelo':metrics(testing,lambda x:model.score(x)>=.9),
              'baseline_fallos_8':metrics(testing,lambda x:x[1]>=8),
              'parametros':model.params,'features':FEATURES}
    return model,result

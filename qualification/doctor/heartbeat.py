"""Outside-VM diagnostic watchdog. Do not infer guest power loss from a silent peer."""
from dataclasses import dataclass


@dataclass
class Watch:
    start: float
    last: float | None = None
    sample: int | None = None
    last_change: float | None = None
    status: str = 'awaiting-peer'

    def observe(self, now, tick=None):
        if now < (self.last if self.last is not None else self.start):
            raise ValueError('host clock reversed')
        if tick is not None:
            if type(tick) is not int or tick <= 0 or (self.sample is not None and tick < self.sample):
                raise ValueError('invalid guest tick')
            self.last=now
            if tick!=self.sample:
                self.last_change=now
                self.sample=tick
        if self.last is None:
            status='peer-silent' if now-self.start>45 else 'awaiting-peer'
        elif now-self.last>45:
            status='peer-silent'
        elif now-self.last_change>120:
            status='observer-stalled'
        else:
            status='peer-observed'
        changed=status!=self.status
        self.status=status
        return status if changed else None

"""Inactive API resource contract; credentials and readiness are not flags."""
from dataclasses import dataclass

@dataclass(frozen=True)
class Resources:
    replicas: int = 1
    content: int = 8
    channel: int = 2
    association: int = 1
    singleton: int = 1
    migrations: int = 1
    reserve: int = 8
    database_budget: int = 32
    def validate(self):
        values=(self.replicas,self.content,self.channel,self.association,self.singleton,self.migrations,self.reserve,self.database_budget)
        if any(type(v) is not int or v<1 for v in values):raise ValueError("resource integers")
        if self.replicas>64 or self.content!=8 or self.channel!=2 or self.association!=1 or not 1<=self.singleton<=4:
            raise ValueError("reviewed API/singleton topology")
        if self.required>self.database_budget:raise ValueError("database connection budget")
        return self
    @property
    def required(self):
        # association: the dedicated primary-association connection each replica
        # holds for the clock supervisor (probe.py 187); counted, never reserve.
        return self.replicas*(self.content+self.channel+self.association)+self.singleton+self.migrations+self.reserve

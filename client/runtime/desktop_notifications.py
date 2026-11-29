"""Bounded private desktop alerts, also while the main window is closed.

Only application-owned generic text enters the local notification service.
Never send chat bodies, account/device credentials or verification codes.
"""
import asyncio
import json
import os
from pathlib import Path
import stat
import subprocess
import threading
import time


def preferences(path):
    try:
        meta=path.lstat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid!=os.getuid() or meta.st_mode&0o077 or meta.st_size>4096:
            return False, False
        value=json.loads(path.read_bytes())
        return value.get('notifications') is True, value.get('language')=='english'
    except (OSError,ValueError,AttributeError):
        return False,False


class Notifications:
    def __init__(self):
        self.seen=False
        self.enabled=False
        self.ids=set()
        self.incoming=0
        self.busy=False
        self.last=0.
        self.lock=threading.Lock()

    def observe(self, enabled, rows, incoming):
        ids={row['id'] for row in rows if isinstance(row,dict) and row.get('outgoing') is False and
             isinstance(row.get('id'),str) and len(row['id'])==32}
        message=self.seen and self.enabled and bool(ids-self.ids)
        control=self.seen and self.enabled and incoming>self.incoming
        self.seen,self.enabled,self.ids,self.incoming=True,enabled,ids,incoming
        return 'control' if enabled and control else 'message' if enabled and message else None

    def tick(self, agent):
        enabled,english=preferences(agent.fixture/'desktop/ui-settings.json')
        try:
            rows=agent.chat.snapshot()['messages']
            connections=agent.p2p.run(agent.p2p.desktop_sessions(),2) if enabled else []
            event=self.observe(enabled,rows,sum(row.get('incoming') is True for row in connections))
        except (OSError,ValueError,KeyError,TimeoutError,asyncio.TimeoutError,RuntimeError):
            return
        now=time.monotonic()
        with self.lock:
            if event is None or self.busy or now-self.last<2: return
            self.busy=True; self.last=now
        def notify():
            try:
                tool=agent.fixture.parent/'tools/usr/bin/gdbus'
                meta=tool.lstat()
                if not stat.S_ISREG(meta.st_mode) or meta.st_uid!=os.getuid() or meta.st_mode&0o022: return
                title=('Remote control' if event=='control' else 'Messages') if english else ('远程控制' if event=='control' else '聊天')
                body=('A device is accessing your desktop. You can end access in Remote Link.' if event=='control'
                      else 'You have a new encrypted device message.') if english else (
                      '有设备正在访问你的桌面，可在 Remote Link 中结束被控。' if event=='control'
                      else '你收到一条新的加密设备消息。')
                subprocess.run([str(tool),'call','--session','--timeout','3','--dest','org.freedesktop.Notifications',
                    '--object-path','/org/freedesktop/Notifications','--method','org.freedesktop.Notifications.Notify',
                    'Remote Link','0','',"'"+title+"'","'"+body+"'",'[]','{}','4000'],
                    env={**os.environ,'LD_LIBRARY_PATH':str(agent.fixture.parent/'tools/usr/lib/x86_64-linux-gnu')},
                    stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=4,check=False)
            except (OSError,subprocess.SubprocessError):
                pass # Alerts cannot kill the agent, chat or a valid session.
            finally:
                with self.lock:self.busy=False
        try:
            threading.Thread(target=notify,name='remote-link-notification',daemon=True).start()
        except RuntimeError:
            with self.lock:self.busy=False

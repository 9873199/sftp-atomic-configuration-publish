"""Independent raw-packet checks for current, narrowed SFTP rights."""
import unittest
from tests import test_sftp_request_rights as fx
from asyncssh import SFTPAttrs
from asyncssh.packet import SSHPacket,String
from asyncssh.constants import FXP_OPEN,FXP_FSETSTAT,FXP_READ,FXP_WRITE,FXP_HANDLE,FXP_DATA,FX_PERMISSION_DENIED,FXF_READ,FXF_WRITE,FXF_CREAT,FXF_TRUNC
from asyncssh.sftp import SFTPRequestAuthorizer

class Contract(unittest.IsolatedAsyncioTestCase):
 async def asyncSetUp(self):
  self.grant=True
  self.calls=[]
  def check(request):self.calls.append(request);return self.grant
  self.auth=SFTPRequestAuthorizer(check);self.server=fx._MemoryServer(self.auth);self.h=fx._CaptureHandler(self.server);self.i=0
 async def process(self,kind,payload):
  self.i+=1;await self.h._process_packet(kind,self.i,payload);return self.h.take_response()
 async def open_write(self):
  response=await self.process(FXP_OPEN,fx._open_packet(b'file',FXF_WRITE|FXF_CREAT))
  self.assertEqual(response[0],FXP_HANDLE);self.server.files[b'file'].data=bytearray(b'keep-data');return fx._handle(response)
 async def test_read_existing_with_read_grant(self):
  await self.open_write();self.grant={'read'}
  response=await self.process(FXP_OPEN,fx._open_packet(b'file',FXF_READ));self.assertEqual(response[0],FXP_HANDLE)
  data=await self.process(FXP_READ,fx._read_packet(fx._handle(response),0,4));self.assertEqual(data[0],FXP_DATA)
 async def test_boolean_deny_fsetstat_has_no_side_effect(self):
  handle=await self.open_write();await self.auth.revoke();self.grant=False
  response=await self.process(FXP_FSETSTAT,SSHPacket(String(handle)+SFTPAttrs(size=2).encode(3)))
  self.assertEqual(fx._status(response),FX_PERMISSION_DENIED);self.assertEqual(self.server.files[b'file'].data,b'keep-data')
 async def test_narrowed_rights_deny_write(self):
  handle=await self.open_write();await self.auth.revoke();self.grant={'read'}
  response=await self.process(FXP_WRITE,fx._write_packet(handle,0,b'changed'))
  self.assertEqual(fx._status(response),FX_PERMISSION_DENIED);self.assertEqual(self.server.files[b'file'].data,b'keep-data')
 async def test_narrowed_rights_deny_fsetstat(self):
  handle=await self.open_write();await self.auth.revoke();self.grant={'read'}
  response=await self.process(FXP_FSETSTAT,SSHPacket(String(handle)+SFTPAttrs(size=2).encode(3)))
  print('FSETSTAT narrowed-to-read status:',fx._status(response),'data:',bytes(self.server.files[b'file'].data),flush=True)
  self.assertEqual(fx._status(response),FX_PERMISSION_DENIED);self.assertEqual(self.server.counts.get('fsetstat',0),0)
 async def test_read_grant_does_not_allow_truncate(self):
  await self.open_write();self.grant={'read'}
  response=await self.process(FXP_OPEN,fx._open_packet(b'file',FXF_READ|FXF_TRUNC))
  print('read-only OPEN+TRUNC packet:',response[0],'data:',bytes(self.server.files[b'file'].data),flush=True)
  self.assertNotEqual(response[0],FXP_HANDLE);self.assertEqual(self.server.files[b'file'].data,b'keep-data')
 async def test_read_grant_does_not_create_file(self):
  self.grant={'read'}
  response=await self.process(FXP_OPEN,fx._open_packet(b'new-file',FXF_READ|FXF_CREAT))
  print('read-only OPEN+CREAT packet:',response[0],'exists:',b'new-file' in self.server.files,flush=True)
  self.assertNotEqual(response[0],FXP_HANDLE);self.assertNotIn(b'new-file',self.server.files)

if __name__=='__main__':unittest.main(verbosity=2)

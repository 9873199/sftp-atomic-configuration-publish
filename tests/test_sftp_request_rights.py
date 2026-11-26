# Copyright (c) 2015-2026 by Ron Frederick <ronf@timeheart.net> and others.
#
# This program and the accompanying materials are made available under
# the terms of the Eclipse Public License v2.0 which accompanies this
# distribution and is available at:
#
#     http://www.eclipse.org/legal/epl-2.0/
#
# This program may also be made available under the following secondary
# licenses when the conditions for such availability set forth in the
# Eclipse Public License v2.0 are satisfied:
#
#    GNU General Public License, Version 2.0, or any later versions of
#    that license
#
# SPDX-License-Identifier: EPL-2.0 OR GPL-2.0-or-later

"""Unit tests for optional SFTP server request authorization"""

import asyncio
import errno
import unittest
from unittest.mock import patch

from asyncssh import SFTPAttrs, SFTPName
from asyncssh.constants import FXP_ATTRS, FXP_CLOSE, FXP_DATA, FXP_FSETSTAT
from asyncssh.constants import FXP_FSTAT, FXP_HANDLE, FXP_LSTAT, FXP_NAME
from asyncssh.constants import FXP_OPEN, FXP_OPENDIR
from asyncssh.constants import FXP_READ, FXP_READDIR, FXP_RENAME
from asyncssh.constants import FXP_STATUS, FXP_WRITE
from asyncssh.constants import FXP_LINK, FXP_EXTENDED, FX_BAD_MESSAGE
from asyncssh.constants import FX_FAILURE, FX_OK, FX_PERMISSION_DENIED
from asyncssh.constants import FX_INVALID_HANDLE
from asyncssh.constants import FXF_READ, FXF_WRITE, FXF_CREAT, FXF_TRUNC
from asyncssh.constants import FXF_EXCL, FXF_OPEN_OR_CREATE
from asyncssh.constants import FXF_CREATE_TRUNCATE, FXF_TRUNCATE_EXISTING
from asyncssh.constants import ACE4_READ_DATA, ACE4_WRITE_DATA
from asyncssh.packet import Boolean, SSHPacket, String, UInt32, UInt64
from asyncssh.sftp import SFTPServerHandler, SFTPRequestAuthorizer


class _Logger:
    """Minimal logger used by the SFTP handler"""

    def get_child(self, _name):
        """Return this logger"""

        return self

    def debug1(self, *_args, **_kwargs):
        """Ignore debug messages"""

    info = debug1


class _Reader:
    """Minimal reader used to construct an SFTP handler"""

    logger = _Logger()


class _Writer:
    """Minimal writer used to construct an SFTP handler"""

    def close(self):
        """Close the writer"""


class _Connection:
    """Minimal SSH connection used to expose a session identity"""

    def get_extra_info(self, name):
        """Return the authenticated username"""

        return 'testuser' if name == 'username' else None


class _Channel:
    """Minimal SSH channel used to expose a session identity"""

    def get_connection(self):
        """Return the connection"""

        return _Connection()


class _MemoryFile:
    """An in-memory file managed by the test server"""

    def __init__(self):
        self.data = bytearray()
        self.closed = False


class _Policy:
    """A configurable, optionally blocking authorization policy"""

    def __init__(self):
        self.allow = True
        self.deny = set()
        self.blocked = set()
        self.block_after = {}
        self.entered = asyncio.Event()
        self.release = asyncio.Event()
        self.release.set()
        self.calls = []
        self.error = None

    async def authorize(self, request):
        """Record and optionally block an authorization request"""

        self.calls.append(request)
        key = (request.operation, request.role)
        blocked = request.operation in self.blocked or key in self.blocked

        if blocked:
            count = sum((call.operation, call.role) == key
                        for call in self.calls)

            if count > self.block_after.get(key, 0):
                self.entered.set()
                await self.release.wait()

        if self.error and request.operation in self.error:
            raise RuntimeError('authorization failed')

        if request.operation in self.deny:
            return False

        return self.allow


class _MemoryServer:
    """An in-memory SFTP filesystem with call counters"""

    def __init__(self, authorizer):
        self.request_authorizer = authorizer
        self.channel = _Channel()
        self.files = {}
        self.counts = {}
        self.names = (b'alpha', b'beta')
        self._authorization_generation = 0

    def _count(self, name):
        """Increment and return a call counter"""

        self.counts[name] = self.counts.get(name, 0) + 1
        return self.counts[name]

    def map_path(self, path):
        """Return the path unchanged"""

        return path

    def open(self, path, pflags, _attrs):
        """Open a file in memory"""

        self._count('open')
        existed = path in self.files

        if existed and pflags & FXF_EXCL:
            raise OSError(errno.EEXIST, 'File already exists')

        if not existed and not pflags & FXF_CREAT:
            raise OSError(errno.ENOENT, 'File not found')

        file_obj = self.files.setdefault(path, _MemoryFile())

        if pflags & FXF_TRUNC:
            file_obj.data.clear()

        return file_obj

    def open56(self, path, desired_access, flags, attrs):
        """Open a file in memory using SFTPv5/v6 arguments"""

        pflags = 0

        if desired_access & ACE4_READ_DATA:
            pflags |= FXF_READ
        if desired_access & ACE4_WRITE_DATA:
            pflags |= FXF_WRITE
        if flags & FXF_OPEN_OR_CREATE:
            pflags |= FXF_CREAT
        if flags in (FXF_CREATE_TRUNCATE, FXF_TRUNCATE_EXISTING):
            pflags |= FXF_TRUNC

        return self.open(path, pflags, attrs)

    def close(self, file_obj):
        """Close a file in memory"""

        self._count('close')
        file_obj.closed = True

    def read(self, file_obj, offset, size):
        """Read data from a file in memory"""

        self._count('read')
        return bytes(file_obj.data[offset:offset+size])

    def write(self, file_obj, offset, data):
        """Write data to a file in memory"""

        self._count('write')
        end = offset + len(data)

        if len(file_obj.data) < end:
            file_obj.data.extend(bytes(end - len(file_obj.data)))

        file_obj.data[offset:end] = data
        return len(data)

    def fstat(self, file_obj):
        """Return attributes of an open file"""

        return SFTPAttrs(size=len(file_obj.data))

    def fsetstat(self, file_obj, attrs):
        """Set attributes on an open file"""

        self._count('fsetstat')

        if attrs.size is not None:
            file_obj.data = file_obj.data[:attrs.size]

    def lstat(self, _path):
        """Return attributes of a path"""

        self._count('lstat')
        return SFTPAttrs()

    def stat(self, _path):
        """Return attributes of a path"""

        self._count('stat')
        return SFTPAttrs()

    async def scandir(self, _path):
        """List directory entries"""

        self._count('scandir')

        for name in self.names:
            yield SFTPName(name, attrs=SFTPAttrs())

    def format_longname(self, name):
        """Fill in a long name for SFTPv3 directory entries"""

        name.longname = b'long'

    def rename(self, oldpath, newpath):
        """Rename a file in memory"""

        self._count('rename')
        self.files[newpath] = self.files.pop(oldpath)

    def posix_rename(self, oldpath, newpath):
        """Rename a file in memory with POSIX semantics"""

        self._count('posix_rename')
        self.files[newpath] = self.files.pop(oldpath)

    def link(self, oldpath, newpath):
        """Create a hard link in memory"""

        self._count('link')
        self.files[newpath] = self.files[oldpath]

    def symlink(self, _oldpath, newpath):
        """Create a symbolic link in memory"""

        self._count('symlink')
        self.files[newpath] = _MemoryFile()

    def exit(self):
        """Shut down the test server"""


class _CaptureHandler(SFTPServerHandler):
    """An SFTP handler which captures responses instead of sending them"""

    def __init__(self, server, version=3):
        super().__init__(server, _Reader(), _Writer(), version)
        self.responses = []

    def send_packet(self, pkttype, pktid, *args):
        """Capture a response packet"""

        self.responses.append((pkttype, pktid,
                               args[1] if len(args) > 1 else b''))

    def take_response(self):
        """Return the last captured response"""

        return self.responses.pop()


def _status(response):
    """Return the status code from a response"""

    pkttype, _, payload = response
    assert pkttype == FXP_STATUS
    return SSHPacket(payload).get_uint32()


def _handle(response):
    """Return the handle from a response"""

    pkttype, _, payload = response
    assert pkttype == FXP_HANDLE
    return SSHPacket(payload).get_string()


def _open_packet(path, pflags):
    """Build an SFTPv3 open packet"""

    return SSHPacket(String(path) + UInt32(pflags) +
                     SFTPAttrs().encode(3))


def _write_packet(handle, offset, data):
    """Build an SFTP write packet"""

    return SSHPacket(String(handle) + UInt64(offset) + String(data))


def _read_packet(handle, offset, length):
    """Build an SFTP read packet"""

    return SSHPacket(String(handle) + UInt64(offset) + UInt32(length))


def _rename_packet(oldpath, newpath):
    """Build an SFTPv3 rename packet"""

    return SSHPacket(String(oldpath) + String(newpath))


def _link_packet(oldpath, newpath):
    """Build an OpenSSH hardlink packet"""

    return SSHPacket(String(newpath) + String(oldpath) + Boolean(False))


class _TestSFTPRequestRights(unittest.IsolatedAsyncioTestCase):
    """Unit tests for revocable SFTP server request rights"""

    def setUp(self):
        self.policy = _Policy()
        self.authorizer = SFTPRequestAuthorizer(self.policy.authorize)
        self.server = _MemoryServer(self.authorizer)
        self.handler = _CaptureHandler(self.server)
        self.pktid = 0

    async def _process(self, pkttype, payload):
        """Process a raw request and return its response"""

        pktid = self.pktid
        self.pktid += 1

        await self.handler._process_packet( # pylint: disable=protected-access
            pkttype, pktid, payload)

        return self.handler.take_response()

    async def _open(self, path=b'file', pflags=FXF_READ):
        """Open a file and return its handle"""

        response = await self._process(FXP_OPEN,
                                       _open_packet(path, pflags))
        pkttype = response[0]
        self.assertEqual(pkttype, FXP_HANDLE)
        return _handle(response)

    async def test_revoke_after_open_blocks_next_write(self):
        """Ensure revocation after open blocks a later write"""

        handle = await self._open(pflags=FXF_WRITE | FXF_CREAT | FXF_TRUNC)

        response = await self._process(
            FXP_WRITE, _write_packet(handle, 0, b'one'))

        self.assertEqual(_status(response), FX_OK)
        self.assertEqual(self.server.files[b'file'].data, b'one')
        self.assertEqual(self.server.counts['write'], 1)

        await self.authorizer.revoke()
        self.policy.deny.add('write')

        response = await self._process(
            FXP_WRITE, _write_packet(handle, 3, b'two'))

        self.assertEqual(_status(response), FX_PERMISSION_DENIED)
        self.assertEqual(self.server.files[b'file'].data, b'one')
        self.assertEqual(self.server.counts['write'], 1)

        write_request = self.policy.calls[-1]
        self.assertEqual(write_request.operation, 'write')
        self.assertEqual(write_request.path, b'file')
        self.assertEqual(write_request.username, 'testuser')
        self.assertIsNotNone(write_request.file_obj)
        self.assertIn('write', write_request.max_rights)
        self.assertEqual(write_request.generation, self.authorizer.generation)

    async def test_handle_rights_are_not_shared(self):
        """Ensure one handle cannot borrow rights granted to another"""

        writable = await self._open(
            pflags=FXF_WRITE | FXF_CREAT | FXF_TRUNC)
        readonly = await self._open(pflags=FXF_READ)

        response = await self._process(
            FXP_WRITE, _write_packet(readonly, 0, b'bad'))

        self.assertEqual(_status(response), FX_PERMISSION_DENIED)
        self.assertEqual(self.server.counts.get('write', 0), 0)

        response = await self._process(
            FXP_WRITE, _write_packet(writable, 0, b'good'))

        self.assertEqual(_status(response), FX_OK)
        self.assertEqual(self.server.files[b'file'].data, b'good')

    async def test_explicit_open_rights_limit_the_handle(self):
        """Ensure granted open rights become the handle maximum"""

        async def _authorize(request):
            """Grant only read access when opening a file"""

            if request.operation == 'open':
                if request.pflags & FXF_WRITE:
                    return {'write'}
                else:
                    return {'read'}

            return True

        authorizer = SFTPRequestAuthorizer(_authorize)
        self.server = _MemoryServer(authorizer)
        self.handler = _CaptureHandler(self.server)
        self.server.files[b'file'] = _MemoryFile()
        self.server.files[b'file'].data = bytearray(b'data')

        handle = await self._open()

        response = await self._process(
            FXP_READ, _read_packet(handle, 0, 4))
        self.assertEqual(response[0], FXP_DATA)

        response = await self._process(
            FXP_FSTAT, SSHPacket(String(handle)))
        self.assertEqual(response[0], FXP_ATTRS)

        response = await self._process(
            FXP_WRITE, _write_packet(handle, 0, b'bad'))
        self.assertEqual(_status(response), FX_PERMISSION_DENIED)
        self.assertEqual(self.server.counts.get('write', 0), 0)

        response = await self._process(
            FXP_FSETSTAT, SSHPacket(String(handle) +
                                    SFTPAttrs(size=2).encode(3)))
        self.assertEqual(_status(response), FX_PERMISSION_DENIED)
        self.assertEqual(self.server.counts.get('fsetstat', 0), 0)

        writable = await self._open(
            pflags=FXF_WRITE | FXF_CREAT | FXF_TRUNC)

        response = await self._process(
            FXP_WRITE, _write_packet(writable, 0, b'good'))
        self.assertEqual(_status(response), FX_OK)

        response = await self._process(
            FXP_FSETSTAT, SSHPacket(String(writable) +
                                    SFTPAttrs(size=4).encode(3)))
        self.assertEqual(_status(response), FX_OK)
        self.assertEqual(self.server.counts['fsetstat'], 1)

        response = await self._process(
            FXP_READ, _read_packet(writable, 0, 4))
        self.assertEqual(_status(response), FX_PERMISSION_DENIED)

    async def test_denied_open_has_no_side_effects(self):
        """Ensure a denied open does not create or truncate a file"""

        self.policy.deny.add('open')

        response = await self._process(
            FXP_OPEN, _open_packet(
                b'file', FXF_WRITE | FXF_CREAT | FXF_TRUNC))

        self.assertEqual(_status(response), FX_PERMISSION_DENIED)
        self.assertNotIn(b'file', self.server.files)
        self.assertEqual(self.server.counts.get('open', 0), 0)

    async def test_denied_opendir_does_not_list_names(self):
        """Ensure a denied opendir does not enumerate directory entries"""

        self.policy.deny.add('opendir')

        response = await self._process(FXP_OPENDIR, SSHPacket(
            String(b'/')))

        self.assertEqual(_status(response), FX_PERMISSION_DENIED)
        self.assertEqual(self.server.counts.get('scandir', 0), 0)

    async def test_rename_requires_both_directions(self):
        """Ensure both locations of a rename are authorized"""

        await self._open(b'old', FXF_WRITE | FXF_CREAT)
        base_calls = len(self.policy.calls)

        self.policy.deny.add('rename')
        self.policy.allow = False

        response = await self._process(
            FXP_RENAME, _rename_packet(b'old', b'new'))

        self.assertEqual(_status(response), FX_PERMISSION_DENIED)
        self.assertEqual(self.server.counts.get('rename', 0), 0)

        self.policy.allow = True
        self.policy.deny.clear()

        response = await self._process(
            FXP_RENAME, _rename_packet(b'old', b'new'))

        self.assertEqual(_status(response), FX_OK)
        self.assertEqual(self.server.counts['rename'], 1)

        rename_calls = self.policy.calls[base_calls:]
        self.assertEqual(len(rename_calls), 4)
        self.assertEqual({call.role for call in rename_calls},
                         {'source', 'destination'})

    async def test_hardlink_requires_both_directions(self):
        """Ensure both locations of a hard link are authorized"""

        await self._open(b'old', FXF_WRITE | FXF_CREAT)

        self.policy.deny.add('hardlink')

        response = await self._process(
            FXP_LINK, _link_packet(b'old', b'new'))

        self.assertEqual(_status(response), FX_PERMISSION_DENIED)
        self.assertEqual(self.server.counts.get('link', 0), 0)

    async def test_late_approval_after_revocation_is_denied(self):
        """Ensure a blocked approval cannot publish success after revocation"""

        handle = await self._open(
            pflags=FXF_WRITE | FXF_CREAT | FXF_TRUNC)

        self.policy.blocked.add('write')
        self.policy.release.clear()

        task = asyncio.create_task(self._process(
            FXP_WRITE, _write_packet(handle, 0, b'late')))

        await self.policy.entered.wait()
        await self.authorizer.revoke()

        self.policy.release.set()
        response = await task

        self.assertEqual(_status(response), FX_PERMISSION_DENIED)
        self.assertEqual(self.server.counts.get('write', 0), 0)

    async def test_authorizer_error_is_denied(self):
        """Ensure an exception from an authorizer denies the request"""

        handle = await self._open(
            pflags=FXF_WRITE | FXF_CREAT | FXF_TRUNC)

        self.policy.error = {'write'}

        response = await self._process(
            FXP_WRITE, _write_packet(handle, 0, b'bad'))

        self.assertEqual(_status(response), FX_PERMISSION_DENIED)
        self.assertEqual(self.server.counts.get('write', 0), 0)

    async def test_close_and_handle_reuse_cannot_revive_approval(self):
        """Ensure a reused handle number does not revive an old approval"""

        handle = await self._open(
            pflags=FXF_WRITE | FXF_CREAT | FXF_TRUNC)

        self.policy.blocked.add('write')
        self.policy.release.clear()

        task = asyncio.create_task(self._process(
            FXP_WRITE, _write_packet(handle, 0, b'old')))

        await self.policy.entered.wait()

        response = await self._process(
            FXP_CLOSE, SSHPacket(String(handle)))

        self.assertEqual(_status(response), FX_OK)
        self.assertEqual(self.server.counts['close'], 1)

        # Force the next open to reuse the same on-the-wire handle number
        self.handler._next_handle = 0 # pylint: disable=protected-access

        reused = await self._open(
            pflags=FXF_WRITE | FXF_CREAT | FXF_TRUNC)

        self.assertEqual(reused, handle)

        self.policy.release.set()
        response = await task

        self.assertIn(_status(response),
                      (FX_PERMISSION_DENIED, FX_INVALID_HANDLE, FX_FAILURE))
        self.assertEqual(self.server.counts.get('write', 0), 0)

    async def test_disconnect_while_approval_pending_is_not_success(self):
        """Ensure a disconnect cannot publish a late write success"""

        handle = await self._open(
            pflags=FXF_WRITE | FXF_CREAT | FXF_TRUNC)

        self.policy.blocked.add('write')
        self.policy.release.clear()

        task = asyncio.create_task(self._process(
            FXP_WRITE, _write_packet(handle, 0, b'late')))

        await self.policy.entered.wait()
        await self.handler._cleanup(None) # pylint: disable=protected-access

        self.policy.release.set()
        response = await task

        self.assertNotEqual(_status(response), FX_OK)
        self.assertEqual(self.server.counts.get('write', 0), 0)

    async def test_readdir_pages_are_reauthorized(self):
        """Ensure each directory page checks the current authorization"""

        response = await self._process(
            FXP_OPENDIR, SSHPacket(String(b'/')))

        self.assertEqual(response[0], FXP_HANDLE)
        handle = _handle(response)
        self.assertEqual(self.server.counts.get('scandir', 0), 0)

        response = await self._process(
            FXP_READDIR, SSHPacket(String(handle)))

        self.assertEqual(response[0], FXP_NAME)
        self.assertEqual(self.server.counts['scandir'], 1)

        await self.authorizer.revoke()
        self.policy.deny.add('readdir')

        response = await self._process(
            FXP_READDIR, SSHPacket(String(handle)))

        self.assertEqual(_status(response), FX_PERMISSION_DENIED)

    async def test_copy_data_rechecks_each_write_chunk(self):
        """Ensure copy-data rechecks authorization for each write chunk"""

        source = await self._open(
            b'src', FXF_READ | FXF_WRITE | FXF_CREAT | FXF_TRUNC)
        dest = await self._open(
            b'dst', FXF_WRITE | FXF_CREAT | FXF_TRUNC)

        self.server.files[b'src'].data = bytearray(b'abcde')

        self.policy.blocked.add(('copy-data', 'write'))
        self.policy.block_after[('copy-data', 'write')] = 1
        self.policy.release.clear()

        payload = SSHPacket(
            String(b'copy-data') + String(source) + UInt64(0) +
            UInt64(0) + String(dest) + UInt64(0))

        with patch('asyncssh.sftp._COPY_DATA_BLOCK_SIZE', 2):
            task = asyncio.create_task(
                self._process(FXP_EXTENDED, payload))

            await self.policy.entered.wait()
            await self.authorizer.revoke()
            self.policy.release.set()

            response = await task

        self.assertEqual(_status(response), FX_PERMISSION_DENIED)
        self.assertEqual(self.server.counts.get('write', 0), 1)
        self.assertEqual(self.server.files[b'dst'].data, b'ab')

    async def test_read_after_revocation_is_denied(self):
        """Ensure reads on an existing handle are reauthorized"""

        handle = await self._open(
            pflags=FXF_READ | FXF_WRITE | FXF_CREAT | FXF_TRUNC)
        self.server.files[b'file'].data = bytearray(b'data')

        response = await self._process(
            FXP_READ, _read_packet(handle, 0, 4))

        self.assertEqual(response[0], FXP_DATA)
        self.assertEqual(self.server.counts['read'], 1)

        await self.authorizer.revoke()
        self.policy.deny.add('read')

        response = await self._process(
            FXP_READ, _read_packet(handle, 0, 4))

        self.assertEqual(_status(response), FX_PERMISSION_DENIED)
        self.assertEqual(self.server.counts['read'], 1)

    async def test_fsetstat_after_revocation_is_denied(self):
        """Ensure fsetstat on an existing handle is reauthorized"""

        handle = await self._open(
            pflags=FXF_WRITE | FXF_CREAT | FXF_TRUNC)
        self.server.files[b'file'].data = bytearray(b'data')

        await self.authorizer.revoke()
        self.policy.deny.add('fsetstat')

        payload = SSHPacket(String(handle) +
                            SFTPAttrs(size=2).encode(3))
        response = await self._process(FXP_FSETSTAT, payload)

        self.assertEqual(_status(response), FX_PERMISSION_DENIED)
        self.assertEqual(self.server.counts.get('fsetstat', 0), 0)
        self.assertEqual(self.server.files[b'file'].data, b'data')

    async def test_v5_open_uses_desired_access_rights(self):
        """Ensure the v5/v6 open entry point supplies requested rights"""

        self.handler = _CaptureHandler(self.server, version=5)

        payload = SSHPacket(
            String(b'file') + UInt32(ACE4_WRITE_DATA) +
            UInt32(FXF_OPEN_OR_CREATE) +
            SFTPAttrs().encode(5))

        response = await self._process(FXP_OPEN, payload)

        self.assertEqual(response[0], FXP_HANDLE)
        handle = _handle(response)
        self.assertIn('write', self.policy.calls[-1].rights)
        self.assertIn('create', self.policy.calls[-1].rights)

        response = await self._process(
            FXP_WRITE, _write_packet(handle, 0, b'v5'))

        self.assertEqual(_status(response), FX_OK)

    async def test_plain_callback_is_shared_across_sessions(self):
        """Ensure the same callback shares revocation across sessions"""

        policy = _Policy()
        server1 = _MemoryServer(policy.authorize)
        server2 = _MemoryServer(policy.authorize)
        handler1 = _CaptureHandler(server1)
        handler2 = _CaptureHandler(server2)

        self.assertIs(handler1._authorizer, # pylint: disable=protected-access
                      handler2._authorizer) # pylint: disable=protected-access

        response = await handler1._process_packet( # pylint: disable=protected-access
            FXP_OPEN, 0,
            _open_packet(b'file', FXF_WRITE | FXF_CREAT | FXF_TRUNC))
        self.assertEqual(response, None)
        handle1 = _handle(handler1.take_response())

        await handler2._process_packet( # pylint: disable=protected-access
            FXP_OPEN, 0,
            _open_packet(b'file', FXF_WRITE | FXF_CREAT | FXF_TRUNC))
        handle2 = _handle(handler2.take_response())

        await handler1._authorizer.revoke() # pylint: disable=protected-access
        policy.deny.add('write')

        await handler2._process_packet( # pylint: disable=protected-access
            FXP_WRITE, 1, _write_packet(handle2, 0, b'no'))
        self.assertEqual(_status(handler2.take_response()),
                         FX_PERMISSION_DENIED)

        await handler1._process_packet( # pylint: disable=protected-access
            FXP_WRITE, 1, _write_packet(handle1, 0, b'no'))
        self.assertEqual(_status(handler1.take_response()),
                         FX_PERMISSION_DENIED)

    async def test_bad_packet_is_not_authorized(self):
        """Ensure malformed packets fail before invoking the authorizer"""

        response = await self._process(FXP_LSTAT, SSHPacket(b''))
        self.assertEqual(_status(response), FX_BAD_MESSAGE)
        self.assertFalse(self.policy.calls)

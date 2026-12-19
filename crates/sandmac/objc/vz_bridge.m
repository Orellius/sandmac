#import "vz_bridge.h"

#import <Foundation/Foundation.h>
#import <Virtualization/Virtualization.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void write_err(char *buf, size_t len, NSString *msg) {
    if (!buf || len == 0) {
        return;
    }
    const char *utf8 = msg ? msg.UTF8String : "unknown Virtualization.framework error";
    if (!utf8) {
        utf8 = "unknown error";
    }
    snprintf(buf, len, "%s", utf8);
}

@interface SandmacVMHandle : NSObject <VZVirtualMachineDelegate>
@property (nonatomic, strong) VZVirtualMachine *vm;
@property (nonatomic, strong) dispatch_queue_t queue;
@property (nonatomic, assign) BOOL stopped;
@property (nonatomic, strong, nullable) NSError *stopError;
@property (nonatomic, strong, nullable) NSFileHandle *consoleInWriteKeepAlive;
@end

@implementation SandmacVMHandle

- (void)guestDidStopVirtualMachine:(VZVirtualMachine *)virtualMachine {
    (void)virtualMachine;
    self.stopped = YES;
    fprintf(stderr, "sandmac-vmm: guestDidStopVirtualMachine\n");
    fflush(stderr);
}

- (void)virtualMachine:(VZVirtualMachine *)virtualMachine didStopWithError:(NSError *)error {
    (void)virtualMachine;
    self.stopped = YES;
    self.stopError = error;
    fprintf(stderr, "sandmac-vmm: didStopWithError: %s\n",
            error ? error.localizedDescription.UTF8String : "unknown");
    fflush(stderr);
}

@end

@interface SandmacVsockHandle : NSObject
@property (nonatomic, strong) VZVirtioSocketConnection *conn;
@end

@implementation SandmacVsockHandle
@end

sandmac_vm_t *sandmac_vm_create(const sandmac_vm_config_t *cfg, char *err_buf, size_t err_buf_len) {
    @autoreleasepool {
        if (!cfg || !cfg->kernel_path || !cfg->cmdline || !cfg->disk_path) {
            write_err(err_buf, err_buf_len, @"invalid null field in sandmac_vm_config_t");
            return NULL;
        }

        VZVirtualMachineConfiguration *vzCfg = [[VZVirtualMachineConfiguration alloc] init];
        vzCfg.CPUCount = cfg->cpu_count > 0 ? cfg->cpu_count : 2;
        vzCfg.memorySize = cfg->memory_bytes > 0 ? cfg->memory_bytes : (2ULL * 1024ULL * 1024ULL * 1024ULL);

        /* Linux ARM64 direct kernel boot */
        NSURL *kernelURL = [NSURL fileURLWithPath:[NSString stringWithUTF8String:cfg->kernel_path]];
        VZLinuxBootLoader *bootLoader = [[VZLinuxBootLoader alloc] initWithKernelURL:kernelURL];
        bootLoader.commandLine = [NSString stringWithUTF8String:cfg->cmdline];
        if (cfg->initrd_path && cfg->initrd_path[0] != '\0') {
            bootLoader.initialRamdiskURL = [NSURL fileURLWithPath:[NSString stringWithUTF8String:cfg->initrd_path]];
        }
        vzCfg.bootLoader = bootLoader;

        /* Generic ARM64 platform */
        vzCfg.platform = [[VZGenericPlatformConfiguration alloc] init];

        /* Entropy device so guest /dev/urandom never blocks */
        vzCfg.entropyDevices = @[ [[VZVirtioEntropyDeviceConfiguration alloc] init] ];

        /* Virtio block device (APFS CoW cloned ext4 disk) */
        NSError *err = nil;
        NSURL *diskURL = [NSURL fileURLWithPath:[NSString stringWithUTF8String:cfg->disk_path]];
        VZDiskImageStorageDeviceAttachment *diskAttach =
            [[VZDiskImageStorageDeviceAttachment alloc] initWithURL:diskURL
                                                           readOnly:(cfg->disk_readonly != 0)
                                                              error:&err];
        if (!diskAttach) {
            write_err(err_buf, err_buf_len,
                      [NSString stringWithFormat:@"disk attachment failed: %@", err.localizedDescription]);
            return NULL;
        }
        VZVirtioBlockDeviceConfiguration *blockDev =
            [[VZVirtioBlockDeviceConfiguration alloc] initWithAttachment:diskAttach];
        vzCfg.storageDevices = @[ blockDev ];

        /* VirtioSocket device (host <-> guest command & patch channel) */
        vzCfg.socketDevices = @[ [[VZVirtioSocketDeviceConfiguration alloc] init] ];

        /* Serial console (hvc0): use an open pipe for stdin so VZ never sees immediate EOF */
        int inPipe[2] = {-1, -1};
        if (pipe(inPipe) != 0) {
            write_err(err_buf, err_buf_len, @"failed to create console input pipe");
            return NULL;
        }
        int outFd = cfg->console_out_fd >= 0 ? dup(cfg->console_out_fd) : open("/dev/null", O_WRONLY);
        if (outFd < 0) {
            close(inPipe[0]);
            close(inPipe[1]);
            write_err(err_buf, err_buf_len, @"failed to open console write fd");
            return NULL;
        }
        NSFileHandle *readHandle = [[NSFileHandle alloc] initWithFileDescriptor:inPipe[0] closeOnDealloc:YES];
        NSFileHandle *inWriteKeepAlive = [[NSFileHandle alloc] initWithFileDescriptor:inPipe[1] closeOnDealloc:YES];
        NSFileHandle *writeHandle = [[NSFileHandle alloc] initWithFileDescriptor:outFd closeOnDealloc:YES];
        VZFileHandleSerialPortAttachment *serialAttach =
            [[VZFileHandleSerialPortAttachment alloc] initWithFileHandleForReading:readHandle
                                                              fileHandleForWriting:writeHandle];
        VZVirtioConsoleDeviceSerialPortConfiguration *serialCfg =
            [[VZVirtioConsoleDeviceSerialPortConfiguration alloc] init];
        serialCfg.attachment = serialAttach;
        vzCfg.serialPorts = @[ serialCfg ];

        /* Optional single-directory VirtioFS workspace mount (never host home) */
        if (cfg->workspace_host_path && cfg->workspace_host_path[0] != '\0') {
            NSURL *wsURL = [NSURL fileURLWithPath:[NSString stringWithUTF8String:cfg->workspace_host_path]];
            VZSharedDirectory *sharedDir =
                [[VZSharedDirectory alloc] initWithURL:wsURL readOnly:(cfg->workspace_readonly != 0)];
            VZSingleDirectoryShare *share = [[VZSingleDirectoryShare alloc] initWithDirectory:sharedDir];
            VZVirtioFileSystemDeviceConfiguration *fsDev =
                [[VZVirtioFileSystemDeviceConfiguration alloc] initWithTag:@"workspace"];
            fsDev.share = share;
            vzCfg.directorySharingDevices = @[ fsDev ];
        } else {
            vzCfg.directorySharingDevices = @[];
        }

        /* Optional FileHandle network device (default Air-Gapped: zero NICs) */
        if (cfg->net_fd >= 0) {
            int dupNetFd = dup(cfg->net_fd);
            if (dupNetFd < 0) {
                write_err(err_buf, err_buf_len, @"failed to dup net_fd");
                return NULL;
            }
            NSFileHandle *netHandle = [[NSFileHandle alloc] initWithFileDescriptor:dupNetFd closeOnDealloc:YES];
            VZFileHandleNetworkDeviceAttachment *netAttach =
                [[VZFileHandleNetworkDeviceAttachment alloc] initWithFileHandle:netHandle];
            VZVirtioNetworkDeviceConfiguration *netDev = [[VZVirtioNetworkDeviceConfiguration alloc] init];
            netDev.attachment = netAttach;
            vzCfg.networkDevices = @[ netDev ];
        } else {
            vzCfg.networkDevices = @[];
        }

        /* Zero audio, zero graphics, zero pointing/keyboard, zero clipboard/spice */
        vzCfg.audioDevices = @[];
        vzCfg.graphicsDevices = @[];
        vzCfg.keyboards = @[];
        vzCfg.pointingDevices = @[];

        if (![vzCfg validateWithError:&err]) {
            write_err(err_buf, err_buf_len,
                      [NSString stringWithFormat:@"VM configuration invalid: %@", err.localizedDescription]);
            return NULL;
        }

        dispatch_queue_t queue = dispatch_queue_create("com.sandmac.vm.queue", DISPATCH_QUEUE_SERIAL);
        VZVirtualMachine *vm = [[VZVirtualMachine alloc] initWithConfiguration:vzCfg queue:queue];

        SandmacVMHandle *handle = [[SandmacVMHandle alloc] init];
        handle.vm = vm;
        handle.queue = queue;
        handle.stopped = NO;
        handle.consoleInWriteKeepAlive = inWriteKeepAlive;
        vm.delegate = handle;

        return (sandmac_vm_t *)CFBridgingRetain(handle);
    }
}

int sandmac_vm_start(sandmac_vm_t *vm_ptr, char *err_buf, size_t err_buf_len) {
    if (!vm_ptr) {
        write_err(err_buf, err_buf_len, @"null vm handle");
        return -1;
    }
    @autoreleasepool {
        SandmacVMHandle *handle = (__bridge SandmacVMHandle *)vm_ptr;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block NSError *startErr = nil;

        dispatch_async(handle.queue, ^{
            [handle.vm startWithCompletionHandler:^(NSError * _Nullable error) {
                startErr = error;
                dispatch_semaphore_signal(sem);
            }];
        });

        dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
        if (startErr) {
            write_err(err_buf, err_buf_len, startErr.localizedDescription);
            return -1;
        }
        return 0;
    }
}

sandmac_vsock_conn_t *sandmac_vm_connect_vsock(
    sandmac_vm_t *vm_ptr,
    uint32_t port,
    char *err_buf,
    size_t err_buf_len
) {
    if (!vm_ptr) {
        write_err(err_buf, err_buf_len, @"null vm handle");
        return NULL;
    }
    @autoreleasepool {
        SandmacVMHandle *handle = (__bridge SandmacVMHandle *)vm_ptr;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block VZVirtioSocketConnection *resultConn = nil;
        __block NSError *connectErr = nil;

        dispatch_async(handle.queue, ^{
            NSArray<VZSocketDevice *> *devices = handle.vm.socketDevices;
            if (devices.count == 0 || ![devices[0] isKindOfClass:[VZVirtioSocketDevice class]]) {
                connectErr = [NSError errorWithDomain:@"com.sandmac.vsock"
                                                 code:1
                                             userInfo:@{NSLocalizedDescriptionKey: @"no VZVirtioSocketDevice attached"}];
                dispatch_semaphore_signal(sem);
                return;
            }
            VZVirtioSocketDevice *sockDev = (VZVirtioSocketDevice *)devices[0];
            [sockDev connectToPort:port
                 completionHandler:^(VZVirtioSocketConnection * _Nullable connection, NSError * _Nullable error) {
                     resultConn = connection;
                     connectErr = error;
                     dispatch_semaphore_signal(sem);
                 }];
        });

        dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
        if (connectErr || !resultConn) {
            write_err(err_buf, err_buf_len,
                      connectErr ? connectErr.localizedDescription : @"vsock connect returned nil connection");
            return NULL;
        }

        SandmacVsockHandle *connHandle = [[SandmacVsockHandle alloc] init];
        connHandle.conn = resultConn;
        return (sandmac_vsock_conn_t *)CFBridgingRetain(connHandle);
    }
}

int sandmac_vsock_conn_fd(const sandmac_vsock_conn_t *conn_ptr) {
    if (!conn_ptr) {
        return -1;
    }
    SandmacVsockHandle *handle = (__bridge SandmacVsockHandle *)conn_ptr;
    return handle.conn.fileDescriptor;
}

void sandmac_vsock_conn_close(sandmac_vsock_conn_t *conn_ptr) {
    if (!conn_ptr) {
        return;
    }
    @autoreleasepool {
        SandmacVsockHandle *handle = (SandmacVsockHandle *)CFBridgingRelease(conn_ptr);
        [handle.conn close];
        handle.conn = nil;
    }
}

int sandmac_vm_request_stop(sandmac_vm_t *vm_ptr, char *err_buf, size_t err_buf_len) {
    if (!vm_ptr) {
        write_err(err_buf, err_buf_len, @"null vm handle");
        return -1;
    }
    @autoreleasepool {
        SandmacVMHandle *handle = (__bridge SandmacVMHandle *)vm_ptr;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block BOOL ok = NO;
        __block NSError *reqErr = nil;

        dispatch_async(handle.queue, ^{
            NSError *err = nil;
            ok = [handle.vm requestStopWithError:&err];
            reqErr = err;
            dispatch_semaphore_signal(sem);
        });

        dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
        if (!ok) {
            write_err(err_buf, err_buf_len, reqErr ? reqErr.localizedDescription : @"requestStop failed");
            return -1;
        }
        return 0;
    }
}

int sandmac_vm_stop(sandmac_vm_t *vm_ptr, char *err_buf, size_t err_buf_len) {
    if (!vm_ptr) {
        write_err(err_buf, err_buf_len, @"null vm handle");
        return -1;
    }
    @autoreleasepool {
        SandmacVMHandle *handle = (__bridge SandmacVMHandle *)vm_ptr;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block NSError *stopErr = nil;

        dispatch_async(handle.queue, ^{
            if (handle.vm.state == VZVirtualMachineStateStopped) {
                dispatch_semaphore_signal(sem);
                return;
            }
            [handle.vm stopWithCompletionHandler:^(NSError * _Nullable error) {
                stopErr = error;
                dispatch_semaphore_signal(sem);
            }];
        });

        dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
        if (stopErr) {
            write_err(err_buf, err_buf_len, stopErr.localizedDescription);
            return -1;
        }
        return 0;
    }
}

int sandmac_vm_state(sandmac_vm_t *vm_ptr) {
    if (!vm_ptr) {
        return 0;
    }
    @autoreleasepool {
        SandmacVMHandle *handle = (__bridge SandmacVMHandle *)vm_ptr;
        __block int state = 0;
        dispatch_sync(handle.queue, ^{
            state = (int)handle.vm.state;
        });
        return state;
    }
}

void sandmac_vm_destroy(sandmac_vm_t *vm_ptr) {
    if (!vm_ptr) {
        return;
    }
    @autoreleasepool {
        SandmacVMHandle *handle = (SandmacVMHandle *)CFBridgingRelease(vm_ptr);
        handle.vm.delegate = nil;
        handle.vm = nil;
    }
}

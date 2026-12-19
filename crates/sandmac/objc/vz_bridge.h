#ifndef SANDMAC_VZ_BRIDGE_H
#define SANDMAC_VZ_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct sandmac_vm sandmac_vm_t;
typedef struct sandmac_vsock_conn sandmac_vsock_conn_t;

typedef struct {
    const char *kernel_path;
    const char *initrd_path;         /* nullable */
    const char *cmdline;
    const char *disk_path;
    int disk_readonly;               /* 0 = rw, 1 = ro */
    const char *workspace_host_path; /* nullable; if non-NULL, mounted as VirtioFS tag "workspace" */
    int workspace_readonly;          /* 0 = rw, 1 = ro */
    int net_fd;                      /* -1 = Air-Gapped (no NIC); >= 0 = DGRAM socket fd */
    int console_out_fd;              /* -1 = /dev/null; >= 0 = write fd for hvc0 */
    uint32_t cpu_count;
    uint64_t memory_bytes;
} sandmac_vm_config_t;

/* Create and validate a headless Linux ARM64 VZVirtualMachine. Returns NULL on error. */
sandmac_vm_t *sandmac_vm_create(const sandmac_vm_config_t *cfg, char *err_buf, size_t err_buf_len);

/* Start the VM synchronously. Returns 0 on success, -1 on error. */
int sandmac_vm_start(sandmac_vm_t *vm, char *err_buf, size_t err_buf_len);

/* Connect to a VirtioSocket port inside the guest. Returns NULL on error. */
sandmac_vsock_conn_t *sandmac_vm_connect_vsock(
    sandmac_vm_t *vm,
    uint32_t port,
    char *err_buf,
    size_t err_buf_len
);

/* Borrow the raw file descriptor owned by a sandmac_vsock_conn_t. */
int sandmac_vsock_conn_fd(const sandmac_vsock_conn_t *conn);

/* Close and release a VZVirtioSocketConnection handle. */
void sandmac_vsock_conn_close(sandmac_vsock_conn_t *conn);

/* Request graceful guest poweroff. Returns 0 on success, -1 on error. */
int sandmac_vm_request_stop(sandmac_vm_t *vm, char *err_buf, size_t err_buf_len);

/* Force-stop the VM synchronously. Returns 0 on success, -1 on error. */
int sandmac_vm_stop(sandmac_vm_t *vm, char *err_buf, size_t err_buf_len);

/* Query current VZVirtualMachineState (0=stopped, 1=running, 3=error, etc.). */
int sandmac_vm_state(sandmac_vm_t *vm);

/* Destroy and free the VM handle. */
void sandmac_vm_destroy(sandmac_vm_t *vm);

#ifdef __cplusplus
}
#endif

#endif /* SANDMAC_VZ_BRIDGE_H */

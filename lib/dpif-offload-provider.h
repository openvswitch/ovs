/*
 * Copyright (c) 2025 Red Hat, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef DPIF_OFFLOAD_PROVIDER_H
#define DPIF_OFFLOAD_PROVIDER_H

#include "cmap.h"
#include "dpif-offload.h"
#include "dpif-provider.h"
#include "ovs-thread.h"
#include "smap.h"
#include "util.h"

#include "openvswitch/list.h"

/* The DPIF Offload Provider introduces an abstraction layer for hardware
 * offload functionality implemented at the netdevice level.  It sits above
 * the netdevice layer within the DPIF (Datapath Interface) framework,
 * providing a standardized API for offloading packet processing tasks to
 * hardware-accelerated datapaths.
 *
 * By decoupling hardware-specific implementations from the core DPIF layer,
 * this abstraction enables greater flexibility, maintainability, and support
 * for multiple hardware offload mechanisms without directly modifying DPIF
 * internals. */

/* DPIF Offload specific structure pointed to in struct dpif. */
struct dpif_offload_provider_collection {
    char *dpif_name;        /* Name of the associated dpif. */

    struct ovs_list list;   /* Note that offload providers will only be added
                             * at dpif creation time and removed during
                             * destruction.  No intermediate additions or
                             * deletions are allowed; hence no locking of the
                             * list is required. */

    struct ovs_mutex mutex; /* Mutex to protect all below. */
    struct ovs_refcount ref_cnt;
};

/* This structure should be treated as opaque by dpif offload implementations.
 */
struct dpif_offload {
    const struct dpif_offload_class *class;
    struct ovs_list dpif_list_node;
    struct dpif_offload_port_mgr *ports;
    char *name;
};


struct dpif_offload_flow_dump {
    struct dpif_offload *offload;
    bool terse;
};

static inline void
dpif_offload_flow_dump_init(struct dpif_offload_flow_dump *dump,
                            const struct dpif_offload *offload, bool terse)
{
    dump->offload = CONST_CAST(struct dpif_offload *, offload);
    dump->terse = terse;
}

struct dpif_offload_flow_dump_thread {
    struct dpif_offload_flow_dump *dump;
};

static inline void
dpif_offload_flow_dump_thread_init(
    struct dpif_offload_flow_dump_thread *thread,
    struct dpif_offload_flow_dump *dump)
{
    thread->dump = dump;
}


struct dpif_offload_class {
    /* Type of DPIF offload provider in this class, e.g., "tc", "dpdk",
     * "dummy", etc. */
    const char *type;

    /* List of DPIF implementation types supported by the offload provider.
     * This is implemented as a pointer to a null-terminated list of const
     * type strings.  For more details on these type strings, see the
     * 'struct dpif_class' definition. */
    const char *const *supported_dpif_types;

    /* Type of flow implementation for this DPIF offload provider. */
    enum dpif_offload_impl_type impl_type;

    /* Called when the dpif offload provider class is registered.  Note that
     * this is the global initialization, not the per dpif one. */
    int (*init)(void);

    /* Attempts to open the offload provider for the specified dpif.
     * If successful, stores a pointer to the new dpif offload in
     * 'dpif_offload **', which must be of class 'dpif_offload_class'.
     * On failure (indicated by a negative return value), there are no
     * requirements for what is stored in 'dpif_offload **'. */
    int (*open)(const struct dpif_offload_class *,
                struct dpif *, struct dpif_offload **);

    /* Closes 'dpif_offload' and frees associated memory and resources.
     * This includes freeing the 'dpif_offload' structure allocated by
     * open() above.  If implementation accesses this provider using
     * RCU pointers, it's responsible for handling deferred deallocation. */
    void (*close)(struct dpif_offload *);
    /* Pass custom configuration options to the offload provider. */
    void (*set_config)(struct dpif_offload *,
                       const struct smap *other_config);

    /* Retrieve debug information from the offload provider in either string
     * (ds) or JSON format.  If both formats are requested, the provider may
     * choose which one to return.  Note that the actual format is unspecified,
     * it's up to the provider to decide what to return.  If 'ds' is supplied,
     * it should be initialized, and might already contain data.  The caller is
     * responsible for freeing any returned 'ds' or 'json' pointers. */
    void (*get_debug)(const struct dpif_offload *offload, struct ds *ds,
                      struct json *json);

    /* Get hardware offload activity counters from the data plane.
     * These counters are not interface offload statistics, but rather a status
     * report of hardware offload management: how many offloads are currently
     * waiting, inserted, etc.  If this function returns an error, the 'stats'
     * structure should not be touched, that is, it remains uninitialized. */
    int (*get_global_stats)(const struct dpif_offload *offload,
                            struct netdev_custom_stats *stats);

    /* Verifies whether the offload provider supports offloading flows for the
     * given 'netdev'.  Returns 'false' if the provider lacks the capabilities
     * to offload on this port, otherwise returns 'true'. */
    bool (*can_offload)(struct dpif_offload *,
                        struct netdev *);

    /* This callback is invoked when a 'netdev' port has been successfully
     * added to the dpif and should be handled by this offload provider.
     * It is assumed that the 'can_offload' callback was previously called
     * and returned 'true' before this function is executed. */
    int (*port_add)(struct dpif_offload *, struct netdev *,
                    odp_port_t port_no);

    /* This callback is invoked when the 'port_no' port has been successfully
     * removed from the dpif.  Note that it is called for every deleted port,
     * even if 'port_added' was never called, as the framework does not track
     * added ports. */
    int (*port_del)(struct dpif_offload *, odp_port_t port_no);

    /* Refreshes the configuration of 'port_no' port.  The same note as above
     * in 'port_deleted' applies here. */
    void (*port_set_config)(struct dpif_offload *, odp_port_t port_no,
                            const struct smap *cfg);

    /* Deletes all offloaded flows for this offload_provider.  Return 0 if
     * successful, otherwise returns a positive errno value. */
    int (*flow_flush)(const struct dpif_offload *);

    /* Flow Dumping Interface for dpif-offload.
     *
     * This interface mirrors the flow dumping interface found in the dpif
     * layer.  For a thorough understanding of the design and expectations,
     * please refer to the documentation in:
     *   - include/openvswitch/dpif.h
     *   - include/openvswitch/dpif-provider.h
     *
     * The dpif-offload flow dumping interface is intended for use only when
     * there is a clear separation between traditional dpif flows and offloaded
     * flows handled by an offload mechanism.
     *
     * For example:
     *   - The 'tc' offload provider installs flow rules via kernel tc without
     *     creating corresponding kernel datapath (dpif) flows.  In such cases,
     *     dumping dpif flows would not reflect the actual set of active
     *     offloaded flows.  This interface provides a way to explicitly
     *     enumerate such offloaded flows.
     *
     * 'flow_dump_create' and 'flow_dump_thread_create' must always return
     * initialized and usable data structures.  Specifically, they must
     * initialize the returned structures using dpif_offload_flow_dump_init()
     * and dpif_offload_flow_dump_thread_init(), respectively, and defer any
     * error reporting until flow_dump_destroy() is called. */
    struct dpif_offload_flow_dump *(*flow_dump_create)(
        const struct dpif_offload *, bool terse);

    int (*flow_dump_next)(struct dpif_offload_flow_dump_thread *,
                          struct dpif_flow *, int max_flows);

    int (*flow_dump_destroy)(struct dpif_offload_flow_dump *);

    struct dpif_offload_flow_dump_thread *(*flow_dump_thread_create)(
        struct dpif_offload_flow_dump *);

    void (*flow_dump_thread_destroy)(struct dpif_offload_flow_dump_thread *);

    /* Executes each of the 'n_ops' operations in 'ops' in order if their
     * 'error' field is negative, placing each operation's results in the
     * 'output' members documented in comments and the 'error' member of each
     * dpif_op.  Operations with a non-negative 'error' value have already been
     * processed by a higher priority offload provider.
     *
     * Note that only the DPIF_OP_FLOW_PUT/DEL/GET operations should be
     * handled, and this is only needed for the
     * DPIF_OFFLOAD_IMPL_FLOWS_PROVIDER_ONLY type of offload providers. */
    void (*operate)(struct dpif *, const struct dpif_offload *,
                    struct dpif_op **, size_t n_ops);

    /* Returns the number of flows offloaded by the offload provider. */
    uint64_t (*flow_count)(const struct dpif_offload *);

    /* Adds or modifies the meter in 'dpif_offload' with the given 'meter_id'
     * and the configuration in 'config'.
     *
     * The meter id specified through 'config->meter_id' is ignored. */
    int (*meter_set)(const struct dpif_offload *, ofproto_meter_id meter_id,
                     struct ofputil_meter_config *);

    /* Queries HW for meter stats with the given 'meter_id'.  Store the stats
     * of dropped packets to band 0.  On failure, a non-zero error code is
     * returned.
     *
     * Note that the 'stats' structure is already initialized, and only the
     * available statistics should be incremented, not replaced.  Those fields
     * are packet_in_count, byte_in_count and band[]->byte_count and
     * band[]->packet_count. */
    int (*meter_get)(const struct dpif_offload *, ofproto_meter_id meter_id,
                     struct ofputil_meter_stats *);

    /* Removes meter 'meter_id' from HW.  Store the stats of dropped packets to
     * band 0.  On failure, a non-zero error code is returned.
     *
     * 'stats' may be passed in as NULL if no stats are needed.  See the above
     * function for additional details on the 'stats' usage. */
    int (*meter_del)(const struct dpif_offload *, ofproto_meter_id meter_id,
                     struct ofputil_meter_stats *);

    /* Return the 'netdev' associated with the port_no if this offload
     * provider is handling offload for this port/netdev.  The returned
     * netdev is owned by the port manager and its reference count is
     * NOT incremented.  Callers needing to hold a reference must call
     * netdev_ref() on the returned netdev.  Returns NULL if port_no is
     * not found. */
    struct netdev *(*get_netdev)(const struct dpif_offload *,
                                 odp_port_t port_no);

    /* These APIs operate directly on the provided netdev for performance
     * reasons.  They are intended for use in fast path processing and should
     * be designed with speed and efficiency in mind. */

    /* Recover and/or set the packet state (contents and metadata) for
     * continued processing in software, and/or perform any additional
     * post-processing required by the offload provider.
     *
     * Return 0 if successful and the packet requires further processing;
     * otherwise, return a positive errno value and take ownership of the
     * packet if errno != EOPNOTSUPP.  Return ECANCELED if the packet was
     * fully consumed by the provider for non-error conditions.
     *
     * When zero (0) is returned, the 'flow_reference' pointer may reference
     * the flow_reference passed to the matching flow.  This can be used to
     * support partial offloads.  The 'alt_actions' pointer may also be set to
     * override the flow's actions, for example because a subset of the actions
     * was already executed in hardware.  Any pointers set must remain valid
     * until the end of the next RCU grace period. */
    int (*netdev_hw_post_process)(const struct dpif_offload *, struct netdev *,
                                  unsigned pmd_id, struct dp_packet *,
                                  struct offload_actions **alt_actions,
                                  void **flow_reference);

    /* Allows the offload provider to override the default UDP tunnel source
     * port selection.  Called during tunnel encapsulation to determine the
     * source port for UDP-based tunnels (VXLAN, Geneve, etc.).
     *
     * If implemented, should return true and set 'src_port' to the desired
     * source port value.  If not implemented or if default behavior is
     * desired, should return false to use the standard source port
     * calculation. */
    bool (*netdev_udp_tnl_get_src_port)(const struct dpif_offload *,
                                        const struct netdev *ingress_netdev,
                                        struct dp_packet *packet,
                                        ovs_be16 *src_port);

    /* Allows the offload provider to override the default dp_hash calculation
     * for a datapath hash action.  Called during packet processing to
     * determine the hash value for datapath operations (e.g., load balancing,
     * packet distribution).
     *
     * Return true and set '*hash' to a nonzero value computed using the
     * requested algorithm and basis.  Zero is reserved to indicate that
     * dp_hash has not been computed.
     *
     * For the same flow, algorithm, and basis, the result must be consistent
     * across PMDs and must match the provider's hardware result if the action
     * can also run in hardware.  For OVS_HASH_ALG_SYM_L4, reversing the flow
     * endpoints must produce the same hash.  The low bits should be well
     * distributed because select groups use them to choose a bucket slot.
     *
     * Return false to use the standard software calculation, including when
     * the provider does not support the requested algorithm.  Leave this
     * callback NULL if no override is needed. */
    bool (*netdev_get_dp_hash)(const struct dpif_offload *,
                               const struct netdev *ingress_netdev,
                               struct dp_packet *,
                               const struct ovs_action_hash *, uint32_t *hash);

    /* Add or modify the specified flow directly in the offload datapath.
     * The actual implementation may choose to handle the offload
     * asynchronously by returning EINPROGRESS and invoking the supplied
     * 'callback' once completed.  If the flow is handled asynchronously, the
     * order should be guaranteed.  For successful synchronous handling, the
     * callback must not be called, and 0 should be returned.  If this call is
     * not successful, a positive errno value should be returned. */
    int (*netdev_flow_put)(const struct dpif_offload *, struct netdev *,
                           struct dpif_offload_flow_put *,
                           void **previous_flow_reference);

    /* Delete the specified flow directly from the offloaded datapath.  See the
     * above 'netdev_flow_put' for implementation details. */
    int (*netdev_flow_del)(const struct dpif_offload *, struct netdev *,
                           struct dpif_offload_flow_del *);

    /* Get offload statistics based on the flows 'ufid'.  Note that this API
     * does NOT support asynchronous handling.  Returns 'true' if the flow was
     * offloaded, 'false' if not.  In the latter case, 'stats' and 'attrs'
     * are not valid. */
    bool (*netdev_flow_stats)(const struct dpif_offload *, struct netdev *,
                              const ovs_u128 *ufid,
                              struct dpif_flow_stats *stats,
                              struct dpif_flow_attrs *attrs);

    /* Registers a callback that is invoked when a flow reference is released
     * by the offload provider, i.e., when the flow reference previously passed
     * to netdev_flow_put() is no longer held by the offload provider. */
    void (*register_flow_unreference_cb)(const struct dpif_offload *,
                                         dpif_offload_flow_unreference_cb *);

    /* The API below is specific to PMD (userspace) thread lifecycle handling.
     *
     * The lifecycle hook may be invoked multiple times for the same PMD
     * thread.  For example, when the thread is reinitialized, this function
     * will be called again and the previous 'ctx' value will be passed back
     * in.  It is the provider's responsibility to decide whether it should
     * be reused, replaced, or cleaned up before storing the new 'ctx' value.
     *
     * When the PMD thread is terminating, this API is called with
     * 'exit == true'.  At that point, the provider must release any resources
     * associated with the previously returned 'ctx'. */
    void (*pmd_thread_lifecycle)(const struct dpif_offload *, bool exit,
                                 unsigned core_id, int numa_id, void **ctx);
};

extern struct dpif_offload_class dpif_offload_dummy_class;
extern struct dpif_offload_class dpif_offload_dummy_x_class;
extern struct dpif_offload_class dpif_offload_dpdk_class;
extern struct dpif_offload_class dpif_offload_tc_class;


/* Structures used by the common dpif port management library functions. */
struct dpif_offload_port_mgr {
    struct ovs_mutex cmap_mod_lock;

    struct cmap odp_port_to_port;
    struct cmap netdev_to_port;
    struct cmap ifindex_to_port;
};

struct dpif_offload_port {
    struct cmap_node odp_port_node;
    struct cmap_node netdev_node;
    struct cmap_node ifindex_node;
    struct netdev *netdev;
    odp_port_t port_no;
    int ifindex;
};


/* Global dpif port management library functions. */
struct dpif_offload_port_mgr *dpif_offload_port_mgr_init(void);
void dpif_offload_port_mgr_destroy(struct dpif_offload *);
bool dpif_offload_port_mgr_add(struct dpif_offload *,
                               struct dpif_offload_port *,
                               struct netdev *netdev, odp_port_t,
                               bool need_ifindex);
struct dpif_offload_port *dpif_offload_port_mgr_remove(struct dpif_offload *,
                                                       odp_port_t);
size_t dpif_offload_port_mgr_port_count(const struct dpif_offload *);
struct dpif_offload_port *dpif_offload_port_mgr_find_by_ifindex(
    const struct dpif_offload *, int ifindex);
struct dpif_offload_port *dpif_offload_port_mgr_find_by_netdev(
    const struct dpif_offload *, struct netdev *);
struct dpif_offload_port *dpif_offload_port_mgr_find_by_odp_port(
    const struct dpif_offload *, odp_port_t);

#define DPIF_OFFLOAD_PORT_FOR_EACH(PORT, OFFLOAD) \
    CMAP_FOR_EACH (PORT, odp_port_node, &(OFFLOAD)->ports->odp_port_to_port)

/* Global functions, called by the dpif layer or offload providers. */
void dpif_offload_module_init(void);
void dpif_offload_set_config(struct dpif *, const struct smap *other_cfg);
void dpif_offload_port_add(struct dpif *, struct netdev *, odp_port_t);
void dpif_offload_port_del(struct dpif *, odp_port_t);
void dpif_offload_port_set_config(struct dpif *, odp_port_t,
                                  const struct smap *cfg);
void dpif_offload_set_netdev_offload(struct netdev *, struct dpif_offload *);
void dpif_offload_flow_dump_create(struct dpif_flow_dump *,
                                   const struct dpif *, bool terse);
int dpif_offload_flow_dump_destroy(struct dpif_flow_dump *);
int dpif_offload_flow_dump_next(struct dpif_flow_dump_thread *,
                                struct dpif_flow *, int max_flows);
void dpif_offload_flow_dump_thread_create(struct dpif_flow_dump_thread *,
                                          struct dpif_flow_dump *);
void dpif_offload_flow_dump_thread_destroy(struct dpif_flow_dump_thread *);
size_t dpif_offload_operate(struct dpif *, struct dpif_op **, size_t n_ops,
                            enum dpif_offload_type offload_type);

static inline void
dpif_offload_assert_class(const struct dpif_offload *dpif_offload,
                          const struct dpif_offload_class *dpif_offload_class)
{
    ovs_assert(dpif_offload->class == dpif_offload_class);
}

#endif /* DPIF_OFFLOAD_PROVIDER_H */

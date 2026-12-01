#include "osal/osal.h"
#include "utils/debug/log.h"
#include "wifi.h"
#include "wifi_port.h"
#include "netif/ethernetif.h"
#include "wifi_manager.h"
#include "lwip/tcpip.h"
#include "drv_adc_measure.h"
#include "utils/debug/ln_assert.h"
#include "utils/system_parameter.h"
#include "utils/sysparam_factory_setting.h"
#include "utils/ln_psk_calc.h"
#include "utils/power_mgmt/ln_pm.h"
#include "hal/hal_adc.h"
#include "ln_nvds.h"
#include "ln_wifi_err.h"
#include "ln_misc.h"
#include "ln882h.h"
#include "hal/hal_flash.h"
#include "usr_app.h"

/* Provisioning framework */
#include "prov_sniffer.h"

/* Protocol drivers */
#include "esptouch_v1_bcast.h"
#include "esptouch_v1_mcast.h"
#include "esptouch_v2.h"

/* =========================================================================
 * Provisioning protocol list
 *
 * ESPTouch V1 broadcast and ESPTouch V1 multicast decoders run simultaneously.
 * The first to decode valid credentials wins.
 *
 *   ESPTouch V1 broadcast  : encodes data in 802.11 frame length
 *   ESPTouch V1 multicast  : encodes data in multicast IP (MAC addr1 field)
 *   ESPTouch V2            : compiled in but not registered by default;
 *                            register esptouch_v2_get_protocol() to enable
 *
 * The APP (EsptouchForAndroid) typically tries multicast first, then falls
 * back to broadcast.  By running both decoders simultaneously the device
 * works regardless of which mode the APP happens to be using.
 * ========================================================================= */
static const prov_protocol_t *s_prov_protos[] = {
    NULL,  /* filled in at runtime: esptouch_get_protocol()        - ESPTouch V1 broadcast  */
    NULL,  /* filled in at runtime: esptouch_mcast_get_protocol()  - ESPTouch V1 multicast  */
};

/* =========================================================================
 * Build-time configuration
 * ========================================================================= */

#define PM_DEFAULT_SLEEP_MODE             (ACTIVE)
#define PM_WIFI_DEFAULT_PS_MODE           (WIFI_NO_POWERSAVE)

#define WIFI_USER_USE_WPA3                (1) /* 0: Not use; 1: Use */

#define USR_APP_TASK_STACK_SIZE           (6*256) //Byte

static OS_Thread_t g_temp_cal_thread;
#define TEMP_APP_TASK_STACK_SIZE          (4*256) //Byte

static OS_Thread_t g_usr_app_thread;

/* declaration */
static void usr_app_task_entry(void *params);
static void temp_cal_app_task_entry(void *params);

static uint8_t mac_addr[6]        = {0x00, 0x50, 0xC2, 0x5E, 0x88, 0x99};
static uint8_t psk_value[40]      = {0x0};

/* Provisioning result - written by prov_done_callback(), read by the app task */
static volatile uint8_t  g_prov_done          = 0;
static volatile uint8_t  g_prov_ok            = 0;
static char              g_prov_ssid[PROV_SSID_MAX_LEN]  = {0};
static char              g_prov_pwd[PROV_PWD_MAX_LEN]    = {0};
static const char       *g_prov_proto_name    = "unknown";

wifi_sta_connect_t connect = {
    .ssid    = g_prov_ssid,
    .pwd     = g_prov_pwd,
    .bssid   = NULL,
    .psk_value = NULL,
};

wifi_scan_cfg_t scan_cfg = {
        .channel   = 0,
        .scan_type = WIFI_SCAN_TYPE_ACTIVE,
        .scan_time = 20,
};

static uint32_t djb_hash_hexdata(const char *input, uint32_t len)
{
    uint32_t hash = 5381;
    int c = *input;

    for (uint32_t i = 0; i < len; i++)
    {
        hash = ((hash << 5) + hash) + c; /* hash * 33 + c */
        input++;
        c = *input;
    }
    return hash;
}

static void chip_uuid_generate_mac(uint8_t mac[6])
{
    uint8_t chip_uid[16] = {0};
    uint32_t hash = 0;
    hal_flash_read_unique_id(chip_uid);
    hash = djb_hash_hexdata((const char *)chip_uid, sizeof(chip_uid));
    mac[0] = 0x00;
    mac[1] = 0x50;
    mac[2] = (uint8_t)((hash) & 0xFF);
    mac[3] = (uint8_t)((hash >> 8) & 0xFF);
    mac[4] = (uint8_t)((hash >> 16) & 0xFF);
    mac[5] = (uint8_t)((hash >> 24) & 0xFF);
}

static void wifi_scan_complete_cb(void * arg)
{
    LN_UNUSED(arg);

    ln_list_t *list;
    uint8_t node_count = 0;
    ap_info_node_t *pnode;

    wifi_manager_ap_list_update_enable(LN_FALSE);

    // 1.get ap info list.
    wifi_manager_get_ap_list(&list, &node_count);

    // 2.print all ap info in the list.
    LN_LIST_FOR_EACH_ENTRY(pnode, ap_info_node_t, list,list)
    {
        uint8_t * mac = (uint8_t*)pnode->info.bssid;
        ap_info_t *ap_info = &pnode->info;

        LOG(LOG_LVL_INFO, "\tCH=%2d,RSSI= %3d,", ap_info->channel, ap_info->rssi);
        LOG(LOG_LVL_INFO, "BSSID:[%02X:%02X:%02X:%02X:%02X:%02X],SSID:\"%s\"\r\n", \
                           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], ap_info->ssid);
    }

    wifi_manager_ap_list_update_enable(LN_TRUE);
}

static void wifi_connect_failed_cb(void * arg)
{
    wifi_sta_connect_failed_reason_t reason = *(wifi_sta_connect_failed_reason_t*)arg;
    LOG(LOG_LVL_INFO, "############ wifi_connect_failed!, reason = %d, please retry. ############\r\n", reason);
}


/* =========================================================================
 * Provisioning callback (called from the prov_sniffer task context)
 * ========================================================================= */

static void prov_done_callback(prov_status_t status, const prov_result_t *result)
{
    if (status == PROV_STATUS_FOUND && result != NULL) {
        memset(g_prov_ssid, 0, PROV_SSID_MAX_LEN);
        memset(g_prov_pwd,  0, PROV_PWD_MAX_LEN);
        strncpy(g_prov_ssid, result->ssid, PROV_SSID_MAX_LEN - 1);
        strncpy(g_prov_pwd,  result->pwd,  PROV_PWD_MAX_LEN  - 1);
        g_prov_proto_name = result->protocol_name ? result->protocol_name : "unknown";

        LOG(LOG_LVL_INFO, "[APP] Provisioning OK  protocol=%s  SSID: \"%s\"  PWD: \"%s\"\r\n", g_prov_proto_name, g_prov_ssid, g_prov_pwd);

        g_prov_ok   = 1;
        g_prov_done = 1;
    } else {
        LOG(LOG_LVL_WARN, "[APP] Provisioning failed (status=%d)\r\n", status);
        g_prov_ok   = 0;
        g_prov_done = 1;
    }
}

static void usr_app_task_entry(void *params)
{
    LN_UNUSED(params);

    wifi_manager_init();

    /* ------------------------------------------------------------------ */
    /* Step 1: Wi-Fi provisioning                                          */
    /*   Three protocols race simultaneously:                              */
    /*     - ESPTouch V1  (Espressif SmartConfig V1)                      */
    /*     - ESPTouch V2  (Espressif SmartConfig V2, no AES)              */
    /*     - AirKiss V1   (WeChat IoT)                                    */
    /*   Channel-lock signals do not overlap - no mutual interference.    */
    /* ------------------------------------------------------------------ */
    LOG(LOG_LVL_INFO, "[APP] Starting provisioning: ESPTouch-V1 广播 + ESPTouch-V1 组播\r\n");

    chip_uuid_generate_mac(mac_addr);
    sysparam_sta_mac_update((const uint8_t *)mac_addr);

    netdev_set_mac_addr(NETIF_IDX_STA, mac_addr);
    netdev_set_active(NETIF_IDX_STA);

    if (WIFI_ERR_NONE != wifi_sta_start(mac_addr, PM_WIFI_DEFAULT_PS_MODE)) {
        LOG(LOG_LVL_ERROR, "[APP] wifi_sta_start() failed!\r\n");
    }

    /* 注册 ESPTouch V1 广播 + ESPTouch V1 组播，双协议竞速（AirKiss 暂时禁用） */
    s_prov_protos[0] = esptouch_get_protocol();       /* ESPTouch V1 广播 */
    s_prov_protos[1] = esptouch_mcast_get_protocol(); /* ESPTouch V1 组播 */

    if (0 != prov_sniffer_start_multi(s_prov_protos, 2, prov_done_callback)) {
        LOG(LOG_LVL_ERROR, "[APP] prov_sniffer_start_multi() failed!\r\n");
        while (1) { OS_MsDelay(5000); }
    }

    LOG(LOG_LVL_INFO, "[APP] Waiting for provisioning (first protocol to decode wins)...\r\n");

    while (!g_prov_done) {
        OS_MsDelay(500);
    }

    while (!g_prov_ok) {
        LOG(LOG_LVL_ERROR, "[APP] Provisioning did not return valid credentials. Halting.\r\n");
        OS_MsDelay(3000);
    }

    LOG(LOG_LVL_INFO, "[APP] Protocol that won: %s\r\n", g_prov_proto_name);

    /* ------------------------------------------------------------------ */
    /* Step 2: Connect to the target AP with the decoded credentials       */
    /* ------------------------------------------------------------------ */
    LOG(LOG_LVL_INFO, "[APP] Connecting to AP: SSID=\"%s\"\r\n", g_prov_ssid);

    wifi_manager_reg_event_callback(WIFI_MGR_EVENT_STA_SCAN_COMPLETE, &wifi_scan_complete_cb);
    wifi_manager_reg_event_callback(WIFI_MGR_EVENT_STA_CONNECT_FAILED, &wifi_connect_failed_cb);

    connect.psk_value = NULL;
    if (strlen(connect.pwd) != 0) {
        if (0 == ln_psk_calc(connect.ssid, connect.pwd, psk_value, sizeof(psk_value))) {
            connect.psk_value = psk_value;
            hexdump(LOG_LVL_INFO, "psk value ", psk_value, sizeof(psk_value));
        }
    }

    wifi_sta_connect_v2(&connect, &scan_cfg, 30);

    /* ------------------------------------------------------------------ */
    /* Step 3: Wait for DHCP IP assignment                                 */
    /* ------------------------------------------------------------------ */
    while (!netdev_got_ip()) {
        OS_MsDelay(1000);
    }

    LOG(LOG_LVL_INFO, "[APP] Got IP address - provisioning done!\r\n");

    /* ------------------------------------------------------------------ */
    /* Step 4: Normal application loop                                     */
    /* ------------------------------------------------------------------ */
    while (1) {
        OS_MsDelay(5000);
    }
}

static void temp_cal_app_task_entry(void *params)
{
    LN_UNUSED(params);
    uint8_t cnt = 0;
    int8_t cap_comp = 0;
    uint16_t adc_val = 0;
    int16_t curr_adc = 0;

    if (NVDS_ERR_OK == ln_nvds_get_xtal_comp_val((uint8_t *)&cap_comp)) {
        if ((uint8_t)cap_comp == 0xFF) {
            cap_comp = 0;
        }
    }

    drv_adc_init();

    wifi_temp_cal_init(drv_adc_read(ADC_CH0), cap_comp);

    while (1)
    {
        OS_MsDelay(1000);

        adc_val = drv_adc_read(ADC_CH0);
        wifi_do_temp_cal_period(adc_val);

        curr_adc = (adc_val & 0xFFF);

        cnt++;
        if ((cnt % 60) == 0) {
            LOG(LOG_LVL_INFO, "adc raw: %4d, temp_IC: %4d\r\n", curr_adc, (int16_t)(25 + (curr_adc - 770) / 2.54f));
            LOG(LOG_LVL_INFO, "Total:%d; Free:%ld;\r\n", OS_HeapSizeGet(), OS_GetFreeHeapSize());
        }
    }
}

void creat_usr_app_task(void)
{
    {
        ln_pm_sleep_mode_set(PM_DEFAULT_SLEEP_MODE);
        // ln_pm_always_clk_disable_select(CLK_G_I2S | CLK_G_WS2811 | CLK_G_SDIO | CLK_G_AES);
        ln_pm_always_clk_disable_select(CLK_G_I2S | CLK_G_WS2811 | CLK_G_SDIO );
    }

    if(OS_OK != OS_ThreadCreate(&g_usr_app_thread, "UsrAPP", usr_app_task_entry, NULL, OS_PRIORITY_BELOW_NORMAL, USR_APP_TASK_STACK_SIZE)) {
        LN_ASSERT(1);
    }

    if(OS_OK != OS_ThreadCreate(&g_temp_cal_thread, "TempAPP", temp_cal_app_task_entry, NULL, OS_PRIORITY_BELOW_NORMAL, TEMP_APP_TASK_STACK_SIZE)) {
        LN_ASSERT(1);
    }

    /* print sdk version */
    {
        LOG(LOG_LVL_INFO, "LN882H SDK Ver: %s [build time:%s][0x%08x]\r\n", LN882H_SDK_VERSION_STRING, LN882H_SDK_BUILD_DATE_TIME, LN882H_SDK_VERSION);
    }
}

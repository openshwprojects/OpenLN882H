#include "FreeRTOS.h"
#include "task.h"
#include "utils/debug/log.h"
#include "utils/debug/ln_assert.h"

#if( configUSE_MALLOC_FAILED_HOOK == 1 )
extern void vApplicationMallocFailedHook( size_t xWantedSize, size_t freeHeapSize );
void vApplicationMallocFailedHook( size_t xWantedSize, size_t freeHeapSize )
{
	/* vApplicationMallocFailedHook() will only be called if malloc failed */
    LOG(LOG_LVL_EMERG,"Malloc Failed, wanted size = %d, freeHeap size = %d\r\n", xWantedSize, freeHeapSize);
    LN_ASSERT(0);
}

extern void vApplicationMallocLargeSizeHook( size_t xWantedSize, size_t freeHeapSize );
void vApplicationMallocLargeSizeHook( size_t xWantedSize, size_t freeHeapSize )
{
    // if (xWantedSize > 1024) {
    //     LOG(LOG_LVL_EMERG,"Malloc large size = %d, freeHeap size = %d\r\n", xWantedSize, freeHeapSize);
    // }
}
#endif

#if (configCHECK_FOR_STACK_OVERFLOW > 0)
extern void vApplicationStackOverflowHook( TaskHandle_t pxTask, char *pcTaskName );
void vApplicationStackOverflowHook( TaskHandle_t pxTask, char *pcTaskName )
{
    ( void ) pcTaskName;
    ( void ) pxTask;

    /* vApplicationStackOverflowHook will only be called if stackoverflow */
    LOG(LOG_LVL_EMERG,"(%s)StackOverFlow\r\n", pcTaskName);
    LN_ASSERT(0);
}
#endif


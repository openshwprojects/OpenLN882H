#include "proj_config.h"
#include "ln882h.h"
#include "utils/wrap_stdio.h"
#include <stdio.h>
#include <string.h>
#include <stdarg.h>

#define WRAP_STDOUT_BUF_SIZE	(256)
static char stdout_buf[WRAP_STDOUT_BUF_SIZE];

#ifdef __CONFIG_OS_KERNEL
  #include "osal/osal.h"
  OS_Mutex_t stdout_mutex;

  static int printf_mutex_lock(void)
  {
      if (__get_PRIMASK() || \
          __get_FAULTMASK() || \
          __get_IPSR() || \
          !OS_ThreadIsSchedulerRunning())
      {
          return 0;
      }

      if (!OS_MutexIsValid(&stdout_mutex)) {
          taskENTER_CRITICAL();
          if (!OS_MutexIsValid(&stdout_mutex)) { /* double check */
              OS_MutexCreate(&stdout_mutex);
          }
          taskEXIT_CRITICAL();
      }

      if (OS_OK == OS_MutexLock(&stdout_mutex, OS_WAIT_FOREVER)) {
          return 1;
      }
      return 0;
  }

  static int printf_mutex_unlock(void)
  {
      if (OS_MutexIsValid(&stdout_mutex)) {
          OS_MutexUnlock(&stdout_mutex);
          return 1;
      }
      return 0;
  }
#else
  static int printf_mutex_lock(void){return 0;};
  static int printf_mutex_unlock(void){return 0;};
#endif


void __sprintf(const char *tag, stdio_write_fn write, const char *format, va_list args)
{
    int locked = printf_mutex_lock();

    vsnprintf(stdout_buf, WRAP_STDOUT_BUF_SIZE, format, args);

    if(write)
    {
        if (tag) {
            write(tag, strlen(tag));
        }
        write(stdout_buf, strlen(stdout_buf));
    }

    if (locked) {
        printf_mutex_unlock();
    }
}

void __wrap_sprintf(stdio_write_fn write, const char *format, ...)
{
    va_list args;

    va_start(args, format);
    __sprintf(NULL, write, format, args);
    va_end(args);
}

void __wrap_stdio_raw_data_flush(const char *buff, stdio_write_fn write, size_t size)
{
    int locked = printf_mutex_lock();

    if (write) {
        write(buff, size);
    }

    if (locked) {
        printf_mutex_unlock();
    }
}

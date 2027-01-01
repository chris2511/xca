/* The test installs its recording functions through pkcs11_lib::ptr(). */
#define CRYPTOKI_EXPORTS
#include "lib/opensc-pkcs11.h"

extern "C" CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR result)
{
	static CK_FUNCTION_LIST functions{};
	functions.version = { 2, 40 };
	functions.C_Initialize = [](void *) -> CK_RV { return CKR_OK; };
	functions.C_Finalize = functions.C_Initialize;
	*result = &functions;
	return CKR_OK;
}

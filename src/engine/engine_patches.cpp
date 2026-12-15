#include "engine_patches.h"
#include <strtools.h>
#include "tier0/dbg.h"
#include <limits.h>
#if defined( CLIENT_DLL ) || defined( GAME_DLL )
#include "tier1/convar.h"
#include "icvar.h"
#endif

// Experiment;
// These detours are experimental and give us access to engine features we
// wouldn't have access to otherwise. It's a shame that we have to be this
// hacky, but it's the only way to get access to things like CheckPassword and
// ClientConnect.

DWORD_PTR GetModuleBaseAddress( HMODULE module )
{
    return reinterpret_cast< DWORD_PTR >( module );
}

DWORD_PTR FindPattern( HMODULE module, const char *pattern, const char *mask )
{
    if ( !module || !pattern || !mask )
        return 0;

#ifndef _WIN32
    // Linux: scan the module's executable segments
    SrcboxCodeRange_t ranges[ 8 ];
    int nRanges = Srcbox_GetModuleCodeRanges( module, ranges, ARRAYSIZE( ranges ) );
    size_t length = strlen( mask );
    for ( int r = 0; r < nRanges; r++ )
    {
        BYTE *data = ranges[ r ].m_pStart;
        for ( size_t i = 0; i + length <= ranges[ r ].m_nSize; i++ )
        {
            bool found = true;
            for ( size_t j = 0; j < length; j++ )
            {
                if ( mask[j] != '?' && pattern[j] != ( char )data[i + j] )
                {
                    found = false;
                    break;
                }
            }
            if ( found )
                return ( DWORD_PTR )&data[i];
        }
    }
    return 0;
#else
    PIMAGE_DOS_HEADER dos = ( PIMAGE_DOS_HEADER )module;
    PIMAGE_NT_HEADERS nt = ( PIMAGE_NT_HEADERS )( ( BYTE * )module + dos->e_lfanew );
    DWORD size = nt->OptionalHeader.SizeOfImage;
    BYTE *data = ( BYTE * )module;
    DWORD length = ( DWORD )strlen( mask );

    for ( DWORD i = 0; i <= size - length; i++ )
    {
        bool found = true;
        for ( DWORD j = 0; j < length; j++ )
        {
            if ( mask[j] != '?' && pattern[j] != ( char )data[i + j] )
            {
                found = false;
                break;
            }
        }
        if ( found )
            return ( DWORD_PTR )&data[i];
    }
    return 0;
#endif
}

#if defined( CLIENT_DLL ) && defined( _WIN32 ) && defined( PLATFORM_64BITS )
struct LoadingFrameSite_t
{
	BYTE *m_pSite;
	int m_nLength;
	BYTE m_Original[ 16 ];
	BYTE m_Patched[ 16 ];
};
static LoadingFrameSite_t s_LoadingFrameSites[ 2 ];
static int s_nLoadingFrameSites = 0;

static void SetLoadingFramePatch( bool bHoldFrame )
{
	for ( int i = 0; i < s_nLoadingFrameSites; i++ )
	{
		LoadingFrameSite_t &site = s_LoadingFrameSites[ i ];
		const BYTE *pBytes = bHoldFrame ? site.m_Patched : site.m_Original;
		if ( memcmp( site.m_pSite, pBytes, site.m_nLength ) == 0 )
			continue;

		DWORD oldProtect;
		if ( !VirtualProtect( site.m_pSite, site.m_nLength, PAGE_EXECUTE_READWRITE, &oldProtect ) )
			continue;
		memcpy( site.m_pSite, pBytes, site.m_nLength );
		VirtualProtect( site.m_pSite, site.m_nLength, oldProtect, &oldProtect );
		FlushInstructionCache( GetCurrentProcess(), site.m_pSite, site.m_nLength );
	}
}

static void LoadingHoldFrameChanged( IConVar *pConVar, const char *pOldValue, float flOldValue )
{
	ConVarRef var( pConVar );
	SetLoadingFramePatch( var.GetBool() );
}

static ConVar srcbox_loading_holdframe( "srcbox_loading_holdframe", "1", FCVAR_ARCHIVE,
	"Keep the last frame on screen with LOADING over it while a level loads (singleplayer HL2 behaviour), instead of black UI-only frames.",
	LoadingHoldFrameChanged );

void ApplyLoadingFramePatch()
{

	static bool s_bApplied = false;
	if ( s_bApplied )
		return;

	HMODULE hEngine = GetModuleHandleA( "engine.dll" );
	if ( !hEngine )
		return;
	s_bApplied = true;

	BYTE *pUpdateScreen = ( BYTE * )FindPattern( hEngine,
		"\x44\x38\x25\x00\x00\x00\x00\x74\x17\xE8\x00\x00\x00\x00\x84\xC0\x0F\x85\x00\x00\x00\x00\xE8\x00\x00\x00\x00\xE9",
		"xxx????xxx????xxxx????x????x" );
	BYTE *pNoSwap = ( BYTE * )FindPattern( hEngine,
		"\x48\x8B\x03\x41\xB0\x01\x45\x33\xC9\x41\x0F\xB6\xD0\x48\x8B\xCB\xFF\x50\x60\xE8\x00\x00\x00\x00\xBA\x05\x00\x00\x00",
		"xxxxxxxxxxxxxxxxxxxx????xxxxx" );
	BYTE *pRenderView = ( BYTE * )FindPattern( hEngine,
		"\x48\x83\x3D\x00\x00\x00\x00\x00\x74\x00\x83\x3D\x00\x00\x00\x00\x06\x75\x00\xB3\x01",
		"xxx????xx?xx????xx?xx" );
	if ( !pUpdateScreen || !pNoSwap || !pRenderView )
	{
		DevWarning( "Loading frame patch: %s not found in engine.dll, left unchanged\n",
			!pUpdateScreen ? "SCR_UpdateScreen" : !pNoSwap ? "V_RenderVGuiOnly_NoSwap" : "V_RenderView" );
		return;
	}

	// host_state.worldmodel, from V_RenderView's cmp qword ptr [rip+rel32], 0
	BYTE *pWorldModel = pRenderView + 8 + *( int * )( pRenderView + 3 );

	// The stub goes in the zero-filled tail of .text (between the end of the code
	// and the end of its last page), which is mapped executable but never used
	static const int STUB_SIZE = 37;
	BYTE *pStub = NULL;
	{
		PIMAGE_DOS_HEADER dos = ( PIMAGE_DOS_HEADER )hEngine;
		PIMAGE_NT_HEADERS nt = ( PIMAGE_NT_HEADERS )( ( BYTE * )hEngine + dos->e_lfanew );
		PIMAGE_SECTION_HEADER sec = IMAGE_FIRST_SECTION( nt );
		for ( int i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++ )
		{
			if ( memcmp( sec->Name, ".text", 6 ) != 0 )
				continue;
			DWORD nEnd = sec->VirtualAddress + sec->Misc.VirtualSize;
			DWORD nStart = ( nEnd + 15 ) & ~15u;
			DWORD nPageEnd = ( nEnd + 0xFFF ) & ~0xFFFu;
			if ( nStart + STUB_SIZE <= nPageEnd )
				pStub = ( BYTE * )hEngine + nStart;
			break;
		}
	}
	if ( !pStub )
	{
		DevWarning( "Loading frame patch: no room for the stub in engine.dll, left unchanged\n" );
		return;
	}
	for ( int i = 0; i < STUB_SIZE; i++ )
	{
		if ( pStub[ i ] != 0 && pStub[ 0 ] != 0x31 )	// zero-filled, or our stub from an earlier load
		{
			DevWarning( "Loading frame patch: .text tail of engine.dll isn't empty, left unchanged\n" );
			return;
		}
	}

	// scr_disabled_for_loading, from the cmp's RIP-relative operand; scr_drawloading follows it
	BYTE *pDisabledForLoading = pUpdateScreen + 7 + *( int * )( pUpdateScreen + 3 );
	BYTE *pDrawLoading = pDisabledForLoading + 1;

	// 1) SCR_UpdateScreen: NOP the call V_RenderVGuiOnly
	{
		LoadingFrameSite_t &site = s_LoadingFrameSites[ 0 ];
		site.m_pSite = pUpdateScreen + 22;
		site.m_nLength = 5;
		memcpy( site.m_Original, site.m_pSite, 5 );
		static const BYTE s_Nop5[ 5 ] = { 0x0F, 0x1F, 0x44, 0x00, 0x00 };
		memcpy( site.m_Patched, s_Nop5, 5 );
	}

	// 2) V_RenderVGuiOnly_NoSwap: ClearBuffers( !( scr_drawloading || host_state.worldmodel ), true, false )
	{
		LoadingFrameSite_t &site = s_LoadingFrameSites[ 1 ];
		site.m_pSite = pNoSwap + 3;
		site.m_nLength = 13;
		memcpy( site.m_Original, site.m_pSite, 13 );
		BYTE *pReturn = site.m_pSite + 13;	// call [rax+60h]

		BYTE stub[ STUB_SIZE ];
		BYTE *p = stub;
		int nRel;
		*p++ = 0x31; *p++ = 0xD2;							// xor  edx, edx
		*p++ = 0x80; *p++ = 0x3D;							// cmp  byte ptr [scr_drawloading], 0
		nRel = ( int )( pDrawLoading - ( pStub + ( p - stub ) + 5 ) );
		memcpy( p, &nRel, 4 ); p += 4; *p++ = 0x00;
		*p++ = 0x75; *p++ = 0x0C;							// jne  done
		*p++ = 0x48; *p++ = 0x83; *p++ = 0x3D;				// cmp  qword ptr [host_state.worldmodel], 0
		nRel = ( int )( pWorldModel - ( pStub + ( p - stub ) + 5 ) );
		memcpy( p, &nRel, 4 ); p += 4; *p++ = 0x00;
		*p++ = 0x75; *p++ = 0x02;							// jne  done
		*p++ = 0xB2; *p++ = 0x01;							// mov  dl, 1
															// done:
		*p++ = 0x41; *p++ = 0xB0; *p++ = 0x01;				// mov  r8b, 1      (clear depth)
		*p++ = 0x45; *p++ = 0x33; *p++ = 0xC9;				// xor  r9d, r9d    (no stencil)
		*p++ = 0x48; *p++ = 0x8B; *p++ = 0xCB;				// mov  rcx, rbx
		*p++ = 0xE9;										// jmp  back to the ClearBuffers call
		nRel = ( int )( pReturn - ( pStub + ( p - stub ) + 4 ) );
		memcpy( p, &nRel, 4 ); p += 4;
		Assert( p - stub == STUB_SIZE );

		DWORD oldProtect;
		if ( !VirtualProtect( pStub, STUB_SIZE, PAGE_EXECUTE_READWRITE, &oldProtect ) )
		{
			DevWarning( "Loading frame patch: couldn't write the stub, left unchanged\n" );
			return;
		}
		memcpy( pStub, stub, STUB_SIZE );
		VirtualProtect( pStub, STUB_SIZE, oldProtect, &oldProtect );
		FlushInstructionCache( GetCurrentProcess(), pStub, STUB_SIZE );

		p = site.m_Patched;
		*p++ = 0xE9;										// jmp  stub
		nRel = ( int )( pStub - ( site.m_pSite + 5 ) );
		memcpy( p, &nRel, 4 ); p += 4;
		static const BYTE s_Nop8[ 8 ] = { 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00 };
		memcpy( p, s_Nop8, 8 );
	}

	s_nLoadingFrameSites = 2;
	SetLoadingFramePatch( srcbox_loading_holdframe.GetBool() );
	DevMsg( "Loading frame patch: applied at engine.dll+0x%X and engine.dll+0x%X\n",
		( unsigned int )( s_LoadingFrameSites[ 0 ].m_pSite - ( BYTE * )hEngine ),
		( unsigned int )( s_LoadingFrameSites[ 1 ].m_pSite - ( BYTE * )hEngine ) );
}
#endif

#if defined( GAME_DLL ) && defined( _WIN32 ) && defined( PLATFORM_64BITS )
static BYTE *s_pMultiplayerSaveJump = NULL;		// IsValidSave's jle
static BYTE *s_pMultiplayerReloadJump = NULL;		// Host_Reload_f's jg
static BYTE s_MultiplayerReloadOriginal[ 6 ];

static void WriteCode( BYTE *pDest, const BYTE *pBytes, int nLength )
{
	if ( memcmp( pDest, pBytes, nLength ) == 0 )
		return;

	DWORD oldProtect;
	if ( !VirtualProtect( pDest, nLength, PAGE_EXECUTE_READWRITE, &oldProtect ) )
		return;
	memcpy( pDest, pBytes, nLength );
	VirtualProtect( pDest, nLength, oldProtect, &oldProtect );
	FlushInstructionCache( GetCurrentProcess(), pDest, nLength );
}

static void SetMultiplayerSavePatch( bool bAllow )
{
	if ( s_pMultiplayerSaveJump )
	{
		const BYTE opcode = bAllow ? 0xEB : 0x7E;	// jmp / jle
		WriteCode( s_pMultiplayerSaveJump, &opcode, 1 );
	}

	if ( s_pMultiplayerReloadJump )
	{
		static const BYTE s_Nop6[ 6 ] = { 0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00 };
		WriteCode( s_pMultiplayerReloadJump, bAllow ? s_Nop6 : s_MultiplayerReloadOriginal, 6 );
	}
}

static BYTE *FindReloadMaxclientsJump( HMODULE hEngine )
{
	if ( !g_pCVar )
		return NULL;

	ConCommand *pReload = g_pCVar->FindCommand( "reload" );
	if ( !pReload )
		return NULL;

	BYTE *pFunction = *( BYTE ** )( ( BYTE * )pReload + 6 * sizeof( void * ) );

	// inside engine.dll's image
	PIMAGE_DOS_HEADER dos = ( PIMAGE_DOS_HEADER )hEngine;
	PIMAGE_NT_HEADERS nt = ( PIMAGE_NT_HEADERS )( ( BYTE * )hEngine + dos->e_lfanew );
	if ( pFunction < ( BYTE * )hEngine || pFunction + 0x40 > ( BYTE * )hEngine + nt->OptionalHeader.SizeOfImage )
		return NULL;

	// cmp sv.m_State,2 / jl / cmp sv.m_nMaxclients,1 / jg / cmp ...,1 / jne, 0x21 bytes in
	static const char s_Pattern[] = "\x83\x3D\x00\x00\x00\x00\x02\x0F\x8C\x00\x00\x00\x00\x83\x3D\x00\x00\x00\x00\x01";
	static const char s_Mask[] = "xx????xxx????xx????x";
	BYTE *pCheck = pFunction + 0x21;
	for ( int i = 0; s_Mask[i]; i++ )
	{
		if ( s_Mask[i] == 'x' && pCheck[i] != ( BYTE )s_Pattern[i] )
			return NULL;
	}

	BYTE *pJump = pCheck + 0x14;
	const bool bOriginal = ( pJump[0] == 0x0F && pJump[1] == 0x8F );
	const bool bPatched = ( pJump[0] == 0x66 && pJump[1] == 0x0F && pJump[2] == 0x1F );
	return ( bOriginal || bPatched ) ? pJump : NULL;
}

static void SaveMultiplayerChanged( IConVar *pConVar, const char *pOldValue, float flOldValue )
{
	ConVarRef var( pConVar );
	SetMultiplayerSavePatch( var.GetBool() );
}

static ConVar sv_save_multiplayer( "sv_save_multiplayer", "1", FCVAR_ARCHIVE,
	"Allow saving ( save, quicksave, autosaves ) when maxplayers is above 1, as with maxplayers 1.",
	SaveMultiplayerChanged );

void ApplyMultiplayerSavePatch()
{
	static bool s_bApplied = false;
	if ( s_bApplied )
		return;

	HMODULE hEngine = GetModuleHandleA( "engine.dll" );
	if ( !hEngine )
		return;
	s_bApplied = true;

	// the original jle, or the jmp from an earlier load of this DLL
	BYTE *pSite = ( BYTE * )FindPattern( hEngine,
		"\x83\x3D\x00\x00\x00\x00\x06\x74\x14\x48\x8D\x0D\x00\x00\x00\x00\xFF\x15\x00\x00\x00\x00\x33\xC0\x48\x83\xC4\x28\xC3\x83\x3D\x00\x00\x00\x00\x01",
		"xx????xxxxxx????xx????xxxxxxxxx????x" );
	if ( !pSite || ( pSite[0x24] != 0x7E && pSite[0x24] != 0xEB ) || pSite[0x25] != 0x14 )
	{
		DevWarning( "Multiplayer save patch: CSaveRestore::IsValidSave not found in engine.dll, left unchanged\n" );
		return;
	}

	s_pMultiplayerSaveJump = pSite + 0x24;

	BYTE *pReloadJump = FindReloadMaxclientsJump( hEngine );
	if ( pReloadJump && pReloadJump[0] == 0x0F )
	{
		memcpy( s_MultiplayerReloadOriginal, pReloadJump, 6 );
		s_pMultiplayerReloadJump = pReloadJump;
	}
	else
	{
		DevWarning( "Multiplayer save patch: reload's check not found in engine.dll, reload stays single-player only\n" );
	}

	SetMultiplayerSavePatch( sv_save_multiplayer.GetBool() );
	DevMsg( "Multiplayer save patch: applied at engine.dll+0x%X ( save ) and engine.dll+0x%X ( reload )\n",
		( unsigned int )( s_pMultiplayerSaveJump - ( BYTE * )hEngine ),
		s_pMultiplayerReloadJump ? ( unsigned int )( s_pMultiplayerReloadJump - ( BYTE * )hEngine ) : 0u );
}
#else
void ApplyMultiplayerSavePatch()
{
}
#endif

void ApplyDetoursOnDllStartup()
{
    // Both DLLs (a dedicated server has no client.dll); a no-op the second time. Before
    // MinHook, which fails with "already initialized" in the second DLL of a listen server.

    if ( MH_Initialize() != MH_OK )
    {
        // DevWarning( "Failed to initialize MinHook.\n" );
        return;
    }
}

void NotifyDetoursOnLevelShutdown()
{
}

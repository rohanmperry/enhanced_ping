/* Bogus shadow.h file for systems that don't use password
 * shadowing. This defines the structure returned by getspnam(), etc
 * and define those functions as macros that return NULL.
 */

struct spwd {
	char *sp_namp;	/* user name */
	char *sp_pwdp;	/* user password */
	long sp_lstchg;	/* password lastchanged date */
	long sp_min;	/* minimum number of days between password changes */
	long sp_max;	/* number of days password is valid */
	long sp_warn;	/* number of days to warn user to change passwd */
	long sp_inact;	/* number of days the login may be inactive */
	long sp_expire;	/* date when the login is no longer valid */
	unsigned long sp_flag;	/* currently not being used */
};

#define getspnam() ((struct spwd *)NULL)

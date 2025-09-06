package utils


import "runtime"

func EstimateIdealThreads() int {
    threads := runtime.NumCPU() * 2
    if threads < 1 {
        return 1
    }
    return threads
}



